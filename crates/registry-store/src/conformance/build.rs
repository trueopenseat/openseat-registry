//! E06 story 6.1: build keys are written once (the first result wins), a
//! built key can turn failed, and job outputs belong to their job.

use super::{Dedupe, T0, digest, enqueue, lease_query, new_job};
use crate::model::{Blob, BuildKey, BuildState, Job};
use crate::repo::{Store, StoreError};

/// A build job leased now (lease 60 s).
async fn leased<S: Store>(s: &S, key: &str) -> Job {
    enqueue(s, vec![new_job("build", key, 60, Dedupe::RearmOnDead)], T0).await;
    s.lease_jobs(&lease_query(&["build"], &[], 1), T0)
        .await
        .unwrap()
        .remove(0)
}

fn key(cache_key: &str, state: BuildState, binary: Option<u8>, job: &Job) -> BuildKey {
    BuildKey {
        cache_key: cache_key.to_owned(),
        source_digest: digest(1),
        package: "acmeutils".into(),
        version: "1.2.0".into(),
        target: "ubuntu-24.04-x86_64".into(),
        r_minor: "4.5".into(),
        image_digest: "sha256:aa".into(),
        state,
        binary: binary.map(|n| (digest(n), 10)),
        provenance: binary.map(|_| serde_json::json!({ "r_version": "4.5.1" })),
        failure: None,
        job_id: Some(job.id),
        created_at: T0,
        updated_at: T0,
    }
}

pub async fn build_keys_are_written_once<S: Store>(s: &S) {
    let j1 = leased(s, "build:k1").await;
    let (f1, now) = (j1.fencing, T0 + 1);
    let first = s
        .record_build_key(&key("build:k1", BuildState::Built, Some(2), &j1), f1, now)
        .await
        .unwrap();
    assert_eq!(first.binary, Some((digest(2), 10)));
    // A late second result for the key changes nothing.
    let again = s
        .record_build_key(&key("build:k1", BuildState::Built, Some(3), &j1), f1, now)
        .await
        .unwrap();
    assert_eq!(again, first);
    assert_eq!(s.build_key("build:k1").await.unwrap(), Some(first.clone()));
    assert_eq!(s.build_by_binary(digest(2)).await.unwrap(), Some(first));
    assert_eq!(s.build_by_binary(digest(3)).await.unwrap(), None);
    let j2 = leased(s, "build:k2").await;
    let failed = s
        .record_build_key(
            &key("build:k2", BuildState::Failed, None, &j2),
            j2.fencing,
            now,
        )
        .await
        .unwrap();
    assert_eq!(failed.state, BuildState::Failed);
    assert_eq!(s.builds_of_source(digest(1)).await.unwrap().len(), 2);
    let why = serde_json::json!({ "class": "compile" });
    assert!(s.fail_build_key("build:k1", &why, T0 + 1).await.unwrap());
    assert!(
        !s.fail_build_key("build:k1", &why, T0 + 2).await.unwrap(),
        "once"
    );
    let k1 = s.build_key("build:k1").await.unwrap().unwrap();
    assert_eq!((k1.state, k1.failure), (BuildState::Failed, Some(why)));
    assert_eq!(
        s.build_by_binary(digest(2)).await.unwrap(),
        None,
        "built only"
    );

    let blob = Blob {
        digest: digest(9),
        size: 42,
        created_at: T0,
    };
    s.put_job_output(j1.id, f1, &blob, now).await.unwrap();
    s.put_job_output(j1.id, f1, &blob, now).await.unwrap();
    assert_eq!(s.job_output(j1.id, digest(9)).await.unwrap(), Some(42));
    assert_eq!(s.job_output(j2.id, digest(9)).await.unwrap(), None);
}

/// Story 6.1 review F59: a key and an output are written only under the
/// job's current lease, checked in the writing transaction.
pub async fn build_writes_are_fenced<S: Store>(s: &S) {
    let j = leased(s, "build:k3").await;
    let blob = Blob {
        digest: digest(8),
        size: 7,
        created_at: T0,
    };
    let k = key("build:k3", BuildState::Built, Some(4), &j);
    for (fencing, now) in [(j.fencing + 1, T0 + 1), (j.fencing, T0 + 60_001)] {
        let e = s.record_build_key(&k, fencing, now).await.unwrap_err();
        assert!(matches!(e, StoreError::LeaseLost { .. }), "{e:?}");
        let e = s
            .put_job_output(j.id, fencing, &blob, now)
            .await
            .unwrap_err();
        assert!(matches!(e, StoreError::LeaseLost { .. }), "{e:?}");
    }
    assert_eq!(s.build_key("build:k3").await.unwrap(), None);
    assert_eq!(s.job_output(j.id, digest(8)).await.unwrap(), None);
    assert!(s.record_build_key(&k, j.fencing, T0 + 1).await.is_ok());
}
