//! E06 story 6.7: a rebuild handed over as the planner will (the story's
//! second pull request), for the tests of the store and the gate.

use super::Reg;
use super::build::TARGET;
use registry_lifecycle::policy::{
    BoxFuture, CheckError, DecideRunner, DecideScript, ScriptAnswer, ScriptFault,
};
use registry_lifecycle::{SupersedeCause, Supersession};
use registry_store::{Decision, LifecycleRepo};
use registry_types::time::{Clock, OffsetClock};
use registry_types::{Digest, Millis, Result};
use serde_json::Value;
use sqlx::Connection;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

pub fn why(cause: SupersedeCause) -> Supersession {
    Supersession {
        cause,
        old_key: "build:old".into(),
        new_key: "build:new".into(),
    }
}

pub async fn holder(reg: &Reg, repo: &str, package: &str, filename: &str) -> Decision {
    let st = reg.state();
    let r = repository(reg, repo).await;
    st.store
        .current_decision_for_file(r.id, package, "1.0", filename)
        .await
        .unwrap()
        .unwrap_or_else(|| panic!("{repo} holds no {filename}"))
}

pub async fn repository(reg: &Reg, repo: &str) -> registry_store::Repository {
    use registry_store::{OrgRepo, RepositoryRepo};
    let store = &reg.state().store;
    let org = store.org_by_name("default").await.unwrap().unwrap();
    store
        .repository_by_name(org.id, repo)
        .await
        .unwrap()
        .unwrap()
}

pub async fn digest_of(reg: &Reg, d: &Decision) -> Digest {
    let a = reg.state().store.artifact(d.artifact_id).await.unwrap();
    a.unwrap().digest
}

/// Another build of `package` 1.0 (told apart by `r_version`), stored as a
/// runner's output and recorded as built with `deps`; its bytes.
pub async fn rebuilt(
    reg: &Reg,
    package: &str,
    r_version: &str,
    source: Digest,
    deps: &[Digest],
) -> Vec<u8> {
    let bytes = registry_eco_r::fixture::binary_package(package, "1.0", r_version);
    let body = registry_blob::bytes_stream(bytes::Bytes::from(bytes.clone()));
    let blob = reg.state().repos.put_output(body, 1 << 24).await.unwrap();
    let mut db = super::writable_db(reg).await;
    // A rebuild of the key a build made here, as the planner names one: its
    // own plans then leave the binary where the test puts it.
    let made: Option<String> = sqlx::query_scalar(
        "SELECT cache_key FROM build_keys WHERE source_digest = $1 AND package = $2
            AND image_digest <> 'sha256:bb' ORDER BY cache_key LIMIT 1",
    )
    .bind(source.to_string())
    .bind(package.to_owned())
    .fetch_optional(&mut db)
    .await
    .unwrap();
    let key = made.map_or_else(
        || format!("build:{package}:{r_version}"),
        |k| format!("{k}:r{}", &super::sha256_hex(r_version.as_bytes())[..32]),
    );
    let size = i64::try_from(bytes.len()).unwrap();
    sqlx::query(
        "INSERT INTO build_keys (cache_key, source_digest, package, version, target, r_minor,
            image_digest, state, binary_digest, binary_size, created_at, updated_at)
         VALUES ($1, $2, $3, '1.0', $4, '4.5', 'sha256:bb', 'built', $5, $6, 1, 1)",
    )
    .bind(key.clone())
    .bind(source.to_string())
    .bind(package.to_owned())
    .bind(TARGET.to_owned())
    .bind(blob.digest().to_string())
    .bind(size)
    .execute(&mut db)
    .await
    .unwrap();
    for d in deps {
        sqlx::query("INSERT INTO build_deps (cache_key, digest) VALUES ($1, $2)")
            .bind(key.clone())
            .bind(d.to_string())
            .execute(&mut db)
            .await
            .unwrap();
    }
    db.close().await.unwrap();
    bytes
}

pub fn digest(bytes: &[u8]) -> Digest {
    registry_blob::digest_of(bytes)
}

/// The rebuild `bytes` over the binary `old` of `repo`.
pub async fn supersede(
    reg: &Reg,
    repo: &str,
    old: &Decision,
    bytes: &[u8],
    cause: SupersedeCause,
) -> Result<Decision> {
    let r = repository(reg, repo).await;
    let st = reg.state();
    st.repos
        .supersede_derived(&r, old, digest(bytes), &why(cause))
        .await
}

/// A `[decide]` runner that answers what it was last told, counting.
pub struct Told {
    pub answer: Mutex<std::result::Result<ScriptAnswer, ScriptFault>>,
    pub asked: AtomicUsize,
    /// The first so many are told to come back.
    pub busy: AtomicUsize,
}

impl DecideRunner for Told {
    fn check<'a>(&'a self, _: &'a str) -> BoxFuture<'a, std::result::Result<i64, CheckError>> {
        Box::pin(async { Ok(1) })
    }
    fn decide<'a>(
        &'a self,
        _: &'a DecideScript,
        _: Value,
    ) -> BoxFuture<'a, std::result::Result<ScriptAnswer, ScriptFault>> {
        let n = self.asked.fetch_add(1, Ordering::SeqCst);
        if n < self.busy.load(Ordering::SeqCst) {
            return Box::pin(async { Err(Self::fault()) });
        }
        Box::pin(async { self.answer.lock().unwrap().clone() })
    }
}

impl Told {
    pub fn fault() -> ScriptFault {
        ScriptFault {
            code: "request.busy".into(),
            message: "told to".into(),
            transient: true,
        }
    }

    pub fn that(answer: std::result::Result<ScriptAnswer, ScriptFault>) -> Arc<Self> {
        Arc::new(Self {
            answer: Mutex::new(answer),
            asked: AtomicUsize::new(0),
            busy: AtomicUsize::new(0),
        })
    }
}

/// The policy of `repo` has a `[decide]` script, which allows everything.
pub async fn asks_a_script(reg: &Reg, repo: &str) {
    let toml = "api = 1\n[decide]\nscript = '''\npolicy(api = 1)\n\ndef decide(ctx):\n    return allow\n'''\n";
    let url = format!("{}/api/v1/orgs/default/repos/{repo}/policy", reg.base);
    let put = reg.http.put(url).bearer_auth(&reg.token);
    let r = reg
        .send(put.header("content-type", "application/toml").body(toml))
        .await;
    assert!(r.status.is_success(), "{}", r.json());
}

/// Runs between what a writer read and its commit; `None`: no more.
pub type Hook = Box<dyn FnMut() -> Option<BoxFuture<'static, ()>> + Send>;

/// A clock that runs `hook` inside each reading: a writer reads it between
/// what it judges by and its commit.
pub struct HookClock {
    pub inner: Arc<OffsetClock>,
    pub hook: Mutex<Hook>,
}

impl Clock for HookClock {
    fn now(&self) -> Millis {
        let hook = (self.hook.lock().unwrap())();
        if let Some(f) = hook {
            tokio::task::block_in_place(|| tokio::runtime::Handle::current().block_on(f));
        }
        self.inner.now()
    }
}
