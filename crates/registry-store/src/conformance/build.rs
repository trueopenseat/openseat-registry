//! E06 story 6.1: build keys are written once (the first result wins), a
//! built key can turn failed, and job outputs belong to their job.

use super::{T0, digest};
use crate::model::{Blob, BuildKey, BuildState};
use crate::repo::Store;
use registry_types::id::JobId;

fn key(cache_key: &str, state: BuildState, binary: Option<u8>) -> BuildKey {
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
        job_id: Some(JobId::new()),
        created_at: T0,
        updated_at: T0,
    }
}

pub async fn build_keys_are_written_once<S: Store>(s: &S) {
    let first = s
        .record_build_key(&key("build:k1", BuildState::Built, Some(2)))
        .await
        .unwrap();
    assert_eq!(first.binary, Some((digest(2), 10)));
    // A late second result for the key changes nothing.
    let again = s
        .record_build_key(&key("build:k1", BuildState::Built, Some(3)))
        .await
        .unwrap();
    assert_eq!(again, first);
    assert_eq!(s.build_key("build:k1").await.unwrap(), Some(first.clone()));
    assert_eq!(s.build_by_binary(digest(2)).await.unwrap(), Some(first));
    assert_eq!(s.build_by_binary(digest(3)).await.unwrap(), None);
    let failed = s
        .record_build_key(&key("build:k2", BuildState::Failed, None))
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

    let (job, other) = (JobId::new(), JobId::new());
    let blob = Blob {
        digest: digest(9),
        size: 42,
        created_at: T0,
    };
    s.put_job_output(job, &blob).await.unwrap();
    s.put_job_output(job, &blob).await.unwrap();
    assert_eq!(s.job_output(job, digest(9)).await.unwrap(), Some(42));
    assert_eq!(s.job_output(other, digest(9)).await.unwrap(), None);
}
