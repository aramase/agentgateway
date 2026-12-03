use std::path::Path;
use std::pin::Pin;
use std::time::Duration;

use agent_core::prelude::*;
use agent_core::readiness;

use crate::client::Client;
use crate::store::Stores;
use crate::types::agent::ListenerTarget;
use crate::types::discovery::SelfIdentitySource;
use crate::types::proto::agent::Resource as ADPResource;
use crate::types::proto::workload::Address as XdsAddress;
use crate::{ConfigSource, ConfigStoreMode, client, config_store, control, store};

#[derive(serde::Serialize)]
pub struct StateManager {
	#[serde(flatten)]
	stores: Stores,

	#[serde(skip_serializing)]
	xds_client: Option<agent_xds::AdsClient>,

	#[serde(skip_serializing)]
	resource_manager: crate::resource_manager::ResourceManager,
}

pub const ADDRESS_TYPE: Strng = strng::literal!("type.googleapis.com/istio.workload.Address");
pub const AUTHORIZATION_TYPE: Strng =
	strng::literal!("type.googleapis.com/istio.security.Authorization");
pub const ADP_TYPE: Strng =
	strng::literal!("type.googleapis.com/agentgateway.dev.resource.Resource");

impl StateManager {
	pub async fn new(
		config: Arc<crate::Config>,
		client: client::Client,
		config_metrics: Arc<agent_xds::Metrics>,
		awaiting_ready: tokio::sync::watch::Sender<()>,
		config_resource_store: Option<config_store::ConfigResourceStore>,
		model_catalog: Arc<crate::llm::catalog::ModelCatalog>,
	) -> anyhow::Result<Self> {
		let xds = &config.xds;
		let stores = Stores::new_with_dynamic_ca_cert_cache(
			config.ipv6_enabled,
			config.threading_mode,
			config.dynamic_ca_cert_cache.clone(),
		);
		let resource_manager = crate::resource_manager::ResourceManager::new(client.clone())?;
		let xds_client = if let Some(addr) = &xds.address {
			let headers = xds
				.headers
				.iter()
				.map(|(name, value)| {
					Ok((
						name.parse::<::http::header::HeaderName>()?,
						value.parse::<::http::HeaderValue>()?,
					))
				})
				.collect::<anyhow::Result<Vec<_>>>()?;
			let connector = control::grpc_connector(
				client.clone(),
				addr.clone(),
				xds.auth.clone(),
				xds.ca_cert.clone(),
				headers,
			)
			.await?;
			Some(
				agent_xds::Config::new(
					agent_xds::GrpcClient::new(connector),
					xds.gateway.clone(),
					xds.namespace.clone(),
				)
				.with_watched_handler::<XdsAddress>(ADDRESS_TYPE, stores.clone().discovery.clone())
				.with_watched_handler::<ADPResource>(ADP_TYPE, stores.clone().binds.clone())
				// .with_watched_handler::<XdsAuthorization>(AUTHORIZATION_TYPE, state)
				.build(config_metrics.clone(), awaiting_ready),
			)
		} else {
			None
		};
		if let Some(cfg) = &xds.local_config {
			let local_client = LocalClient {
				config: config.clone(),
				stores: stores.clone(),
				cfg: cfg.clone(),
				config_resource_store: config_resource_store.clone(),
				model_catalog,
				client,
				resource_manager: resource_manager.clone(),
				gateway: ListenerTarget {
					gateway_name: xds.gateway.clone(),
					gateway_namespace: xds.namespace.clone(),
					listener_name: None,
					port: None,
				},
				metrics: config_metrics,
			};
			Box::pin(local_client.run()).await?;
		}
		Ok(Self {
			stores,
			xds_client,
			resource_manager,
		})
	}

	pub fn stores(&self) -> Stores {
		self.stores.clone()
	}

	pub fn resource_manager(&self) -> crate::resource_manager::ResourceManager {
		self.resource_manager.clone()
	}

	pub async fn run(self) -> anyhow::Result<()> {
		match self.xds_client {
			Some(xds) => xds.run().await.map_err(|e| anyhow::anyhow!(e)),
			None => Ok(()),
		}
	}
}

/// LocalClient serves as a local file reader alternative for XDS. This is intended for testing.
#[derive(Debug, Clone)]
pub struct LocalClient {
	config: Arc<crate::Config>,
	pub cfg: ConfigSource,
	pub config_resource_store: Option<config_store::ConfigResourceStore>,
	pub model_catalog: Arc<crate::llm::catalog::ModelCatalog>,
	pub stores: Stores,
	pub client: Client,
	pub resource_manager: crate::resource_manager::ResourceManager,
	pub gateway: ListenerTarget,
	pub metrics: Arc<agent_xds::Metrics>,
}

impl LocalClient {
	pub async fn run(self) -> Result<(), anyhow::Error> {
		let next_state = self.reload_config(PreviousState::default()).await?;
		if let ConfigSource::File(path) = &self.cfg {
			self.watch_config_file(path, next_state).await?;
		} else {
			self.watch_resource_changes(next_state);
		}

		Ok(())
	}

	async fn watch_config_file(
		&self,
		path: &Path,
		mut next_state: PreviousState,
	) -> anyhow::Result<()> {
		let watch_options = crate::util::WatchFilesOptions::default().close_on_removal(true);
		let mut watched =
			crate::util::watch_files_with_options(vec![path.to_path_buf()], watch_options)?;
		info!("Watching config file: {}", path.display());

		let lc: LocalClient = self.to_owned();
		let path = path.to_path_buf();
		let mut resource_changes = lc.resource_manager.subscribe_changes();
		let mut config_store_changes = lc
			.config_resource_store
			.as_ref()
			.map(config_store::ConfigResourceStore::subscribe_changes);
		tokio::task::spawn(async move {
			let mut retry = ReloadRetry::new();
			loop {
				tokio::select! {
					changed = watched.changed_invalidated() => {
						let Some(invalidated) = changed else {
							break;
						};
						next_state = lc.reload_config_after_change(next_state).await;
						if invalidated {
							match crate::util::watch_files_with_options(vec![path.clone()], watch_options) {
								Ok(new_watched) => watched = new_watched,
								Err(e) => {
									warn!("failed to re-watch config file {}: {e}", path.display());
									break;
								},
							}
						}
					}
					changed = resource_changes.changed() => {
						if changed.is_err() {
							break;
						}
						let resource = resource_changes.borrow().resource.clone();
						info!(resource, "resource changed, reloading");
						next_state = lc.reload_config_after_change(next_state).await;
					}
					changed = async {
						match &mut config_store_changes {
							Some(changes) => changes.changed().await,
							None => std::future::pending().await,
						}
					} => {
						if changed.is_err() {
							break;
						}
						info!("config resource changed, reloading");
						next_state = lc.reload_config_after_change(next_state).await;
					}
					() = retry.ready() => {
						info!("retrying failed config reload");
						next_state = lc.reload_config_after_change(next_state).await;
					}
				}
				retry.schedule(lc.reload_failed());
			}
		});

		Ok(())
	}

	fn watch_resource_changes(&self, mut next_state: PreviousState) {
		let lc = self.clone();
		let mut resource_changes = self.resource_manager.subscribe_changes();
		let mut config_store_changes = self
			.config_resource_store
			.as_ref()
			.map(config_store::ConfigResourceStore::subscribe_changes);
		tokio::task::spawn(async move {
			let mut retry = ReloadRetry::new();
			loop {
				tokio::select! {
					changed = resource_changes.changed() => {
						if changed.is_err() {
							break;
						}
						let resource = resource_changes.borrow().resource.clone();
						info!(resource, "resource changed, reloading");
						next_state = lc.reload_config_after_change(next_state).await;
					}
					changed = async {
						match &mut config_store_changes {
							Some(changes) => changes.changed().await,
							None => std::future::pending().await,
						}
					} => {
						if changed.is_err() {
							break;
						}
						info!("config resource changed, reloading");
						next_state = lc.reload_config_after_change(next_state).await;
					}
					() = retry.ready() => {
						info!("retrying failed config reload");
						next_state = lc.reload_config_after_change(next_state).await;
					}
				}
				retry.schedule(lc.reload_failed());
			}
		});
	}

	async fn reload_config(&self, prev: PreviousState) -> anyhow::Result<PreviousState> {
		let config_content = self.config_content().await?;
		let resources =
			crate::resource_manager::ResourceFetcher::managed(self.resource_manager.clone());
		let config = crate::types::local::NormalizedLocalConfig::from_expanded(
			&self.config,
			&resources,
			self.gateway.clone(),
			config_content,
		)
		.await?;
		let model_catalog = config
			.model_catalog
			.unwrap_or_else(|| self.config.model_catalog.sources.clone());
		self.model_catalog.replace_sources(model_catalog).await?;
		self
			.config
			.logging
			.standard_attributes
			.store(config.standard_attributes);
		self.config.logging.session.store(config.session_attribute);
		info!("loaded config from {:?}", self.cfg);

		// Sync binds first, but always run discovery sync even when a new bind cannot open.
		// Propagating bind errors before discovery sync would skip workload/service state.
		let bind_result = self.stores.binds.sync_local(
			config.binds,
			config.listener_routes,
			config.listener_tcp_routes,
			config.policies,
			config.backends,
			config.route_groups,
			prev.binds,
		);
		let next_discovery =
			self
				.stores
				.discovery
				.sync_local(config.services, config.workloads, prev.discovery)?;
		let next_binds = bind_result?;
		self
			.config
			.budget_policy
			.apply_registration(config.budget_registration)?;
		self.config.config_reload_status.record_success();

		Ok(PreviousState {
			binds: next_binds,
			discovery: next_discovery,
		})
	}

	async fn config_content(&self) -> anyhow::Result<String> {
		if self.config.storage.mode == ConfigStoreMode::Hybrid
			&& let Some(store) = &self.config_resource_store
		{
			return config_store::materialize_hybrid_config(&self.cfg, store).await;
		}
		crate::types::local::expand_env(&self.cfg.read_to_string().await?)
	}

	async fn reload_config_after_change(&self, prev: PreviousState) -> PreviousState {
		debug!("Config dependency changed, reloading...");
		match self.reload_config(prev.clone()).await {
			Ok(nxt) => {
				self.metrics.config_synchronized.set(1);
				debug!("Config reloaded successfully");
				nxt
			},
			Err(e) => {
				self.metrics.config_synchronized.set(0);
				self
					.config
					.config_reload_status
					.record_failure(e.to_string());
				error!("Failed to reload config: {}", e);
				prev
			},
		}
	}

	fn reload_failed(&self) -> bool {
		self.config.config_reload_status.last_error().is_some()
	}
}

const RELOAD_RETRY_MIN: Duration = Duration::from_secs(1);
const RELOAD_RETRY_MAX: Duration = Duration::from_secs(60);

/// Retries a failed config reload with exponential backoff.
struct ReloadRetry {
	delay: Option<Duration>,
	sleep: Pin<Box<tokio::time::Sleep>>,
	// Set when ready() fires, so the next schedule() knows it follows a retry.
	retried: bool,
}

impl ReloadRetry {
	fn new() -> Self {
		Self {
			delay: None,
			sleep: Box::pin(tokio::time::sleep(Duration::ZERO)),
			retried: false,
		}
	}

	/// Resolves when a retry is due. Never resolves while the last reload succeeded.
	async fn ready(&mut self) {
		if self.delay.is_none() {
			return std::future::pending().await;
		}
		self.sleep.as_mut().await;
		self.retried = true;
	}

	/// Arms the next retry after a reload. A failed retry doubles the delay;
	/// any other failed reload starts again from the minimum.
	fn schedule(&mut self, failed: bool) {
		let retried = std::mem::take(&mut self.retried);
		self.delay = match self.delay {
			_ if !failed => None,
			Some(delay) if retried => Some((delay * 2).min(RELOAD_RETRY_MAX)),
			_ => Some(RELOAD_RETRY_MIN),
		};
		if let Some(delay) = self.delay {
			self
				.sleep
				.as_mut()
				.reset(tokio::time::Instant::now() + delay);
		}
	}
}

#[derive(Clone, Debug, Default)]
pub struct PreviousState {
	pub binds: store::BindPreviousState,
	pub discovery: store::DiscoveryPreviousState,
}

const SELF_WORKLOAD_TIMEOUT: Duration = Duration::from_secs(60);

/// Populates the discovery store's self_workload according to `config.self_identity`.
///
/// For `Static`, sets the cached workload synchronously and rebuckets.
/// For `Wds`, blocks readiness until WDS delivers the workload or timeout expires.
pub fn start_self_workload_resolution(
	config: &crate::Config,
	stores: Stores,
	ready: &readiness::Ready,
) {
	match &config.self_identity {
		Some(SelfIdentitySource::Static(w)) => {
			let store = stores.discovery.read();
			store.self_workload.set((**w).clone());
			store.rebucket_all();
		},
		Some(SelfIdentitySource::Wds {
			name,
			namespace,
			cluster_id,
		}) => {
			let task = ready.register_task("self workload");
			let name = name.clone();
			let namespace = namespace.clone();
			let cluster_id = cluster_id.clone();
			let has_xds = config.xds.address.is_some();
			tokio::spawn(async move {
				watch_self_workload(stores, name, namespace, cluster_id, Some(task), has_xds).await;
			});
		},
		None => {},
	}
}

async fn watch_self_workload(
	stores: Stores,
	name: Strng,
	namespace: Strng,
	cluster_id: Strng,
	mut ready_task: Option<readiness::BlockReady>,
	has_xds: bool,
) {
	let mut inserts = stores.discovery.read().workloads.subscribe_inserts();

	// allow a cluster id mismatch as a very common misconfiguration is that the control plane and
	// dataplane mismatch on this but if we do hit a conflict (should be rare) we use the cluster_id
	// as a tiebreaker
	let lookup = |store: &crate::store::DiscoveryStore| {
		store
			.workloads
			.find_by_name(&name, &namespace)
			.max_by_key(|w| w.cluster_id == cluster_id)
			.cloned()
	};

	{
		let store = stores.discovery.read();
		if let Some(w) = lookup(&store) {
			store.self_workload.set((*w).clone());
			store.rebucket_all();
			return;
		}
	}

	// Without XDS nothing will ever insert workloads; drop the task and stop.
	if !has_xds {
		return;
	}

	// wait for any change before starting our timeout if the control plane is down, or xDS is
	// otherwise slow we don't want to bail early without locality info
	if inserts.changed().await.is_err() {
		return;
	}

	let deadline = tokio::time::sleep(SELF_WORKLOAD_TIMEOUT);
	tokio::pin!(deadline);
	loop {
		{
			let store = stores.discovery.read();
			if let Some(w) = lookup(&store) {
				store.self_workload.set((*w).clone());
				store.rebucket_all();
				return;
			}
		}
		tokio::select! {
			_ = &mut deadline, if ready_task.is_some() => {
				warn!(
					%namespace, %name,
					"timed out waiting for own workload in WDS after {:?}; unblocking readiness, still watching",
					SELF_WORKLOAD_TIMEOUT
				);
				// drop the task, but keep looping so we can still populate the self_workload if it shows up later
				ready_task = None;
			}
			r = inserts.changed() => {
				if r.is_err() {
					return;
				}
			}
		}
	}
}

#[cfg(test)]
mod tests {
	use std::path::PathBuf;
	use std::sync::Arc;

	use agent_core::readiness::Ready;
	use tokio_stream::StreamExt;

	use super::*;
	use crate::ConfigSource;
	use crate::store::{BindEvent, DiscoveryPreviousState, LocalWorkload, Stores};
	use crate::types::discovery::Workload;

	const TASK_NAME: &str = "self workload";

	fn test_config() -> crate::Config {
		crate::config::parse_config("{}".to_string(), None).expect("parse default config")
	}

	fn test_stores() -> Stores {
		Stores::new(false, crate::ThreadingMode::Multithreaded)
	}

	fn test_client() -> Client {
		Client::new(
			&client::Config {
				resolver_cfg: hickory_resolver::config::ResolverConfig::default(),
				resolver_opts: hickory_resolver::config::ResolverOpts::default(),
				max_ttl: None,
			},
			None,
			crate::BackendConfig::default(),
			None,
		)
	}

	fn local_config(remove_field: &str) -> String {
		format!(
			r#"
config:
  standardAttributes:
    user: '"{remove_field}"'
  modelCatalog:
  - inline:
      providers:
        custom:
          models:
            {remove_field}:
              rates:
                input: "1"
frontendPolicies:
  accessLog:
    remove:
    - {remove_field}
"#
		)
	}

	fn wds_identity(name: &str, ns: &str, cluster: &str) -> SelfIdentitySource {
		SelfIdentitySource::Wds {
			name: name.into(),
			namespace: ns.into(),
			cluster_id: cluster.into(),
		}
	}

	async fn wait_task_dropped(ready: &Ready) {
		while ready.pending().contains(TASK_NAME) {
			tokio::time::sleep(Duration::from_millis(10)).await;
		}
	}

	async fn replace_config(path: &Path, remove_field: &str) {
		let replacement = path.with_extension(format!("{remove_field}.tmp"));
		fs_err::tokio::write(&replacement, local_config(remove_field))
			.await
			.unwrap();
		fs_err::rename(&replacement, path).unwrap();
	}

	async fn wait_for_access_log_remove(config: &crate::Config, stores: &Stores, remove_field: &str) {
		tokio::time::timeout(Duration::from_secs(5), async {
			loop {
				let frontend = stores.binds.read().frontend_policies(config.gateway_ref());
				if frontend
					.access_log
					.as_ref()
					.is_some_and(|access_log| access_log.remove.contains(remove_field))
				{
					return;
				}
				tokio::time::sleep(Duration::from_millis(10)).await;
			}
		})
		.await
		.unwrap_or_else(|_| panic!("timed out waiting for access log remove {remove_field}"));
	}

	async fn wait_for_catalog_model(catalog: &crate::llm::catalog::ModelCatalog, model: &str) {
		tokio::time::timeout(Duration::from_secs(5), async {
			loop {
				if catalog
					.list_models()
					.providers
					.iter()
					.any(|provider| provider.models.iter().any(|candidate| candidate == model))
				{
					return;
				}
				tokio::time::sleep(Duration::from_millis(10)).await;
			}
		})
		.await
		.unwrap_or_else(|_| panic!("timed out waiting for catalog model {model}"));
	}

	const TEST_JWKS: &str = r#"{"keys":[{"use":"sig","kty":"EC","kid":"XhO06x8JjWH1wwkWkyeEUxsooGEWoEdidEpwyd_hmuI","crv":"P-256","alg":"ES256","x":"XZHF8Em5LbpqfgewAalpSEH4Ka2I2xjcxxUt2j6-lCo","y":"g3DFz45A7EOUMgmsNXatrXw1t-PG5xsbkxUs851RxSE"}]}"#;

	// Like local_config, plus a gateway policy that reads its JWKS from `jwks`.
	fn local_config_with_jwks(remove_field: &str, jwks: &Path) -> String {
		format!(
			r#"{}
policies:
- name:
    name: jwt
    namespace: ""
  target:
    gateway:
      gatewayName: gw
      gatewayNamespace: ns
  policy:
    jwtAuth:
      issuer: agentgateway.dev
      audiences: [test.agentgateway.dev]
      jwks:
        file: {}
"#,
			local_config(remove_field),
			jwks.display()
		)
	}

	fn file_client(config: &Arc<crate::Config>, stores: &Stores, path: &Path) -> LocalClient {
		let mut registry = prometheus_client::registry::Registry::default();
		let client = test_client();
		LocalClient {
			config: config.clone(),
			cfg: ConfigSource::File(path.to_path_buf()),
			config_resource_store: None,
			model_catalog: crate::llm::catalog::ModelCatalog::empty(),
			stores: stores.clone(),
			resource_manager: crate::resource_manager::ResourceManager::new(client.clone()).unwrap(),
			client,
			gateway: config.gateway(),
			metrics: Arc::new(agent_xds::Metrics::new(&mut registry)),
		}
	}

	// Starts a file-watching client on `first` and then rewrites the config to
	// reference a JWKS file that does not exist yet, so the reload fails.
	async fn start_with_failed_reload(
		dir: &Path,
	) -> (Arc<crate::Config>, Stores, LocalClient, PathBuf) {
		let path = dir.join("config.yaml");
		// Keep the JWKS outside the watched config directory.
		let jwks_dir = dir.join("jwks");
		fs_err::create_dir(&jwks_dir).unwrap();
		let jwks = jwks_dir.join("jwks.json");
		fs_err::tokio::write(&path, local_config("first"))
			.await
			.unwrap();

		let mut config = test_config();
		config.xds.local_config = Some(ConfigSource::File(path.clone()));
		let config = Arc::new(config);
		let stores = test_stores();
		let local_client = file_client(&config, &stores, &path);
		local_client.clone().run().await.unwrap();
		wait_for_access_log_remove(&config, &stores, "first").await;

		fs_err::tokio::write(&path, local_config_with_jwks("second", &jwks))
			.await
			.unwrap();
		tokio::time::timeout(Duration::from_secs(5), async {
			while config.config_reload_status.last_error().is_none() {
				tokio::time::sleep(Duration::from_millis(10)).await;
			}
		})
		.await
		.expect("reload with a missing JWKS file should fail");
		(config, stores, local_client, jwks)
	}

	#[tokio::test(start_paused = true)]
	async fn reload_retry_backoff_grows_and_resets() {
		async fn assert_due_after(retry: &mut ReloadRetry, secs: u64) {
			let start = tokio::time::Instant::now();
			retry.ready().await;
			let elapsed = start.elapsed();
			let want = Duration::from_secs(secs);
			assert!(
				elapsed >= want && elapsed < want + Duration::from_millis(10),
				"retry due after {elapsed:?}, want {want:?}"
			);
		}
		let never = Duration::from_secs(3600);

		let mut retry = ReloadRetry::new();
		assert!(
			tokio::time::timeout(never, retry.ready()).await.is_err(),
			"no retry before any failure"
		);

		retry.schedule(true);
		for secs in [1, 2, 4, 8, 16, 32, 60, 60] {
			assert_due_after(&mut retry, secs).await;
			retry.schedule(true);
		}

		// Ten minutes of persistent failure is a handful of retries, not a spin.
		let mut retry = ReloadRetry::new();
		retry.schedule(true);
		let start = tokio::time::Instant::now();
		let mut retries = 0;
		while tokio::time::timeout_at(start + Duration::from_secs(600), retry.ready())
			.await
			.is_ok()
		{
			retries += 1;
			retry.schedule(true);
		}
		// 1+2+4+8+16+32 = 63s, then one every 60s.
		assert_eq!(retries, 14);

		// A failure that was not a retry, such as after a file change, starts over.
		retry.schedule(true);
		assert_due_after(&mut retry, 1).await;
		retry.schedule(true);
		// A retry cancelled before it was due does not count as a retry.
		assert!(
			tokio::time::timeout(Duration::from_millis(500), retry.ready())
				.await
				.is_err()
		);
		retry.schedule(true);
		assert_due_after(&mut retry, 1).await;

		// Success stops retrying.
		retry.schedule(false);
		assert!(tokio::time::timeout(never, retry.ready()).await.is_err());
		// A later failure starts again from the minimum.
		retry.schedule(true);
		assert_due_after(&mut retry, 1).await;
	}

	#[tokio::test]
	async fn failed_reload_is_retried_without_file_change() {
		let dir = tempfile::tempdir().unwrap();
		let (config, stores, _client, jwks) = start_with_failed_reload(dir.path()).await;

		// Only the dependency appears; the config file is not touched again.
		fs_err::tokio::write(&jwks, TEST_JWKS).await.unwrap();
		wait_for_access_log_remove(&config, &stores, "second").await;
		assert!(config.config_reload_status.last_error().is_none());
	}

	#[tokio::test]
	async fn failed_listener_bind_is_retried_without_file_change() {
		let dir = tempfile::tempdir().unwrap();
		let path = dir.path().join("config.yaml");
		fs_err::tokio::write(&path, local_config("first"))
			.await
			.unwrap();
		let mut config = test_config();
		config.xds.local_config = Some(ConfigSource::File(path.clone()));
		let config = Arc::new(config);
		let stores = test_stores();
		let mut events = stores.binds.write().subscribe();
		let local_client = file_client(&config, &stores, &path);
		local_client.run().await.unwrap();
		wait_for_access_log_remove(&config, &stores, "first").await;

		// Hold the port on the address the gateway binds, then add a listener on it.
		let ip: std::net::IpAddr = if cfg!(target_family = "unix") && config.ipv6_enabled {
			std::net::Ipv6Addr::UNSPECIFIED.into()
		} else {
			std::net::Ipv4Addr::UNSPECIFIED.into()
		};
		let holder = std::net::TcpListener::bind((ip, 0)).unwrap();
		let port = holder.local_addr().unwrap().port();
		let with_bind = format!(
			r#"{}
binds:
- port: {port}
  listeners:
  - routes:
    - backends:
      - host: 127.0.0.1:1
"#,
			local_config("second")
		);
		fs_err::tokio::write(&path, with_bind).await.unwrap();
		tokio::time::timeout(Duration::from_secs(5), async {
			while config.config_reload_status.last_error().is_none() {
				tokio::time::sleep(Duration::from_millis(10)).await;
			}
		})
		.await
		.expect("reload with a held port should fail");

		// The retry at about 1s fails too while the port is held.
		tokio::time::sleep(Duration::from_millis(1500)).await;
		assert!(
			config.config_reload_status.last_error().is_some(),
			"retry must not report success while the listener is not open"
		);

		// Release the port; the next retry opens the listener without a file change.
		drop(holder);
		let event = tokio::time::timeout(Duration::from_secs(5), events.next())
			.await
			.expect("timed out waiting for the listener to open");
		assert!(
			matches!(&event, Some(BindEvent::Add(bind, _)) if bind.address.port() == port),
			"unexpected bind event {event:?}"
		);
		tokio::time::timeout(Duration::from_secs(5), async {
			while config.config_reload_status.last_error().is_some() {
				tokio::time::sleep(Duration::from_millis(10)).await;
			}
		})
		.await
		.expect("successful retry should clear the reload error");
	}

	#[tokio::test]
	async fn file_change_during_retry_backoff_reloads_immediately() {
		let dir = tempfile::tempdir().unwrap();
		let (config, stores, _client, _jwks) = start_with_failed_reload(dir.path()).await;

		// Retries at about 1s and 3s fail; the next one is not due until about 7s.
		tokio::time::sleep(Duration::from_millis(3500)).await;
		assert!(config.config_reload_status.last_error().is_some());

		let path = dir.path().join("config.yaml");
		fs_err::tokio::write(&path, local_config("third"))
			.await
			.unwrap();
		tokio::time::timeout(
			Duration::from_secs(2),
			wait_for_access_log_remove(&config, &stores, "third"),
		)
		.await
		.expect("file change should reload before the next retry");
		assert!(config.config_reload_status.last_error().is_none());
	}

	#[test]
	fn runtime_shutdown_during_retry_backoff_is_prompt() {
		let rt = tokio::runtime::Builder::new_multi_thread()
			.worker_threads(1)
			.enable_all()
			.build()
			.unwrap();
		let dir = tempfile::tempdir().unwrap();
		let (config, _stores, client, _jwks) = rt.block_on(start_with_failed_reload(dir.path()));
		drop(client);

		let start = std::time::Instant::now();
		rt.shutdown_timeout(Duration::from_secs(10));
		assert!(
			start.elapsed() < Duration::from_secs(2),
			"shutdown waited {:?}",
			start.elapsed()
		);
		// The watch task, and the pending retry with it, is gone.
		assert_eq!(Arc::strong_count(&config), 1);
	}

	#[tokio::test]
	async fn wds_without_xds_must_not_block_readiness_forever() {
		let mut config = test_config();
		assert!(
			config.xds.address.is_none(),
			"precondition violated — XDS_ADDRESS leaked from env"
		);
		config.self_identity = Some(wds_identity("gw", "ns", "c"));

		let stores = test_stores();
		let ready = Ready::new();
		start_self_workload_resolution(&config, stores, &ready);

		assert!(ready.pending().contains(TASK_NAME));

		tokio::time::timeout(Duration::from_secs(5), wait_task_dropped(&ready))
			.await
			.expect("'self workload' readiness task blocked forever without XDS");
	}

	#[tokio::test]
	async fn wds_populates_self_workload_when_matching_workload_is_inserted() {
		let mut config = test_config();
		config.xds.address = Some("http://example.invalid:15010".to_string());
		config.self_identity = Some(wds_identity("gw", "ns", "c"));

		let stores = test_stores();
		let ready = Ready::new();
		start_self_workload_resolution(&config, stores.clone(), &ready);

		let workload = Workload {
			uid: "uid-1".into(),
			name: "gw".into(),
			namespace: "ns".into(),
			cluster_id: "c".into(),
			..Default::default()
		};
		stores
			.discovery
			.sync_local(
				vec![],
				vec![LocalWorkload {
					workload,
					services: Default::default(),
				}],
				DiscoveryPreviousState::default(),
			)
			.expect("sync_local");

		tokio::time::timeout(Duration::from_secs(5), wait_task_dropped(&ready))
			.await
			.expect("task should clear once matching workload is inserted");
		assert!(stores.discovery.read().self_workload.get().is_some());
	}

	#[tokio::test]
	async fn file_config_reloads_after_repeated_rename_replacement() {
		let dir = tempfile::tempdir().unwrap();
		let path = dir.path().join("config.yaml");
		fs_err::tokio::write(&path, local_config("first"))
			.await
			.unwrap();

		let mut config = test_config();
		config.xds.local_config = Some(ConfigSource::File(path.clone()));
		let config = Arc::new(config);
		let stores = test_stores();
		let mut registry = prometheus_client::registry::Registry::default();
		let metrics = Arc::new(agent_xds::Metrics::new(&mut registry));
		let client = test_client();
		let resource_manager = crate::resource_manager::ResourceManager::new(client.clone()).unwrap();
		let model_catalog = crate::llm::catalog::ModelCatalog::empty();
		let local_client = LocalClient {
			config: config.clone(),
			cfg: ConfigSource::File(path.clone()),
			config_resource_store: None,
			model_catalog: model_catalog.clone(),
			stores: stores.clone(),
			client,
			resource_manager,
			gateway: config.gateway(),
			metrics,
		};

		local_client.clone().run().await.unwrap();
		wait_for_access_log_remove(&config, &stores, "first").await;
		wait_for_catalog_model(&model_catalog, "first").await;
		let first_attributes = config.logging.standard_attributes.load_full();

		fs_err::tokio::write(&path, local_config("ready"))
			.await
			.unwrap();
		wait_for_access_log_remove(&config, &stores, "ready").await;
		wait_for_catalog_model(&model_catalog, "ready").await;

		replace_config(&path, "second").await;
		wait_for_access_log_remove(&config, &stores, "second").await;
		wait_for_catalog_model(&model_catalog, "second").await;

		fs_err::tokio::write(&path, local_config("ready-again"))
			.await
			.unwrap();
		wait_for_access_log_remove(&config, &stores, "ready-again").await;
		wait_for_catalog_model(&model_catalog, "ready-again").await;

		replace_config(&path, "third").await;
		wait_for_access_log_remove(&config, &stores, "third").await;
		wait_for_catalog_model(&model_catalog, "third").await;
		let current_attributes = config.logging.standard_attributes.load_full();
		let request = crate::http::Request::new(crate::http::Body::empty());
		let exec = crate::cel::Executor::new_request(&request);
		for (snapshot, expected) in [(&first_attributes, "first"), (&current_attributes, "third")] {
			let expression = snapshot
				.add
				.iter()
				.find(|(name, _)| name.as_ref() == "agentgateway.user")
				.unwrap()
				.1;
			assert_eq!(
				exec.eval(expression).unwrap().as_string().unwrap(),
				expected
			);
		}

		// Reject invalid expressions without publishing a partial attribute update.
		let invalid = local_config("invalid").replace("'\"invalid\"'", "'('");
		fs_err::tokio::write(&path, invalid).await.unwrap();
		assert!(
			local_client
				.reload_config(PreviousState::default())
				.await
				.is_err()
		);
		let retained = config.logging.standard_attributes.load_full();
		let expression = retained
			.add
			.iter()
			.find(|(name, _)| name.as_ref() == "agentgateway.user")
			.unwrap()
			.1;
		assert_eq!(exec.eval(expression).unwrap().as_string().unwrap(), "third");
	}

	#[tokio::test]
	async fn rejected_reload_records_error_and_recovery_clears_it() {
		let dir = tempfile::tempdir().unwrap();
		let path = dir.path().join("config.yaml");
		fs_err::tokio::write(&path, local_config("first"))
			.await
			.unwrap();

		let mut config = test_config();
		config.xds.local_config = Some(ConfigSource::File(path.clone()));
		let config = Arc::new(config);
		let stores = test_stores();
		let mut registry = prometheus_client::registry::Registry::default();
		let metrics = Arc::new(agent_xds::Metrics::new(&mut registry));
		let client = test_client();
		let resource_manager = crate::resource_manager::ResourceManager::new(client.clone()).unwrap();
		let local_client = LocalClient {
			config: config.clone(),
			cfg: ConfigSource::File(path.clone()),
			config_resource_store: None,
			model_catalog: crate::llm::catalog::ModelCatalog::empty(),
			stores,
			client,
			resource_manager,
			gateway: config.gateway(),
			metrics,
		};

		// The initial successful load starts with no recorded error.
		let prev = local_client
			.reload_config(PreviousState::default())
			.await
			.unwrap();
		assert!(config.config_reload_status.last_error().is_none());

		// A rejected reload records its error alongside the config_synchronized metric.
		let invalid = local_config("invalid").replace("'\"invalid\"'", "'('");
		fs_err::tokio::write(&path, invalid).await.unwrap();
		let _ = local_client.reload_config_after_change(prev.clone()).await;
		assert!(
			config
				.config_reload_status
				.last_error()
				.is_some_and(|e| !e.is_empty()),
			"rejected reload should record its error"
		);

		// A subsequent successful reload clears the error.
		fs_err::tokio::write(&path, local_config("second"))
			.await
			.unwrap();
		let _ = local_client.reload_config_after_change(prev).await;
		assert!(config.config_reload_status.last_error().is_none());
	}
}
