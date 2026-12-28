//! Multi-kind `AdapterRegistry` and object-safe `DynAdapter` abstraction (`BULK`).
//!
//! Allows a single runtime supervisor or gateway router to host multiple distinct
//! profile adapters (`analyze.v1`, `analyze.v2`, `verify.v1`, `slice.v1`, etc.)
//! behind a uniform trait object while preserving strict per-kind wire limits,
//! manifest routing, and CAS/inline artifact storage semantics.
use crate::Result;
use crate::cas::CasStore;
use crate::journal::Adapter;
use crate::protocol::{Put, Wire, object};
use crate::sqlite::Db;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::marker::PhantomData;
use std::sync::Arc;

/// Static metadata and limits exported by any registered `DynAdapter`.
#[derive(Clone, Copy, Debug)]
pub struct AdapterDescriptor {
    pub kind: &'static str,
    pub profile: &'static str,
    pub wire: Wire,
    pub staging: usize,
    pub max_artifact_file: usize,
    pub in_flight_memory: usize,
    pub cas_enabled: bool,
    pub cas_threshold: usize,
    pub schema: &'static str,
}

/// Object-safe runtime adapter interface supporting multi-kind dispatch.
pub trait DynAdapter: Send + Sync {
    fn descriptor(&self) -> AdapterDescriptor;
    fn validate_put(&self, put: &Put, data: &[u8]) -> Result<()>;
    fn parse_manifest_inputs(&self, manifest_bytes: &[u8]) -> Result<Vec<(String, String, usize)>>;
    fn check_pins(&self, pins: &Value, manifest_bytes: &[u8]) -> Result<()>;
    fn receipt_extra(&self, manifest_bytes: Option<&[u8]>) -> Result<Value>;
    fn store_artifacts(
        &self,
        db: &Db,
        cas: &CasStore,
        key: &str,
        artifacts: &[(String, Vec<u8>)],
    ) -> Result<()>;
    fn fetch_artifact(&self, db: &Db, cas: &CasStore, key: &str, role: &str) -> Result<Vec<u8>>;
    fn expire_artifacts(&self, db: &Db, key: &str) -> Result<usize>;
    fn retained_bytes(&self, db: &Db) -> Result<usize>;
}

/// Type-erased bridge turning any static `A: Adapter` into a `DynAdapter`.
pub struct TypedAdapterBridge<A, O>
where
    A: Adapter + Send + Sync + 'static,
    A::Pins: DeserializeOwned,
    O: Fn(&[(String, Vec<u8>)]) -> Result<A::Outputs> + Send + Sync + 'static,
{
    kind: &'static str,
    profile: &'static str,
    inner: A,
    pack_outputs: O,
    _marker: PhantomData<fn() -> A>,
}

impl<A, O> TypedAdapterBridge<A, O>
where
    A: Adapter + Send + Sync + 'static,
    A::Pins: DeserializeOwned,
    O: Fn(&[(String, Vec<u8>)]) -> Result<A::Outputs> + Send + Sync + 'static,
{
    pub fn new(kind: &'static str, profile: &'static str, inner: A, pack_outputs: O) -> Self {
        Self { kind, profile, inner, pack_outputs, _marker: PhantomData }
    }
}

impl<A, O> DynAdapter for TypedAdapterBridge<A, O>
where
    A: Adapter + Send + Sync + 'static,
    A::Pins: DeserializeOwned,
    O: Fn(&[(String, Vec<u8>)]) -> Result<A::Outputs> + Send + Sync + 'static,
{
    fn descriptor(&self) -> AdapterDescriptor {
        AdapterDescriptor {
            kind: self.kind,
            profile: self.profile,
            wire: A::WIRE,
            staging: A::STAGING,
            max_artifact_file: A::MAX_ARTIFACT_FILE,
            in_flight_memory: A::IN_FLIGHT_MEMORY,
            cas_enabled: A::CAS_ENABLED,
            cas_threshold: A::CAS_THRESHOLD,
            schema: A::SCHEMA,
        }
    }

    fn validate_put(&self, put: &Put, data: &[u8]) -> Result<()> {
        if put.kind == "manifest" {
            A::parse(data)?;
            Ok(())
        } else {
            self.inner.validate(put, data)
        }
    }

    fn parse_manifest_inputs(&self, manifest_bytes: &[u8]) -> Result<Vec<(String, String, usize)>> {
        let m = A::parse(manifest_bytes)?;
        Ok(A::inputs(&m)
            .into_iter()
            .map(|(k, h, sz)| (k.to_owned(), h.to_owned(), sz))
            .collect())
    }

    fn check_pins(&self, pins: &Value, manifest_bytes: &[u8]) -> Result<()> {
        let parsed_pins: A::Pins =
            serde_json::from_value(pins.clone()).map_err(|_| "pin_mismatch")?;
        let m = A::parse(manifest_bytes)?;
        A::check(&parsed_pins, &m)
    }

    fn receipt_extra(&self, manifest_bytes: Option<&[u8]>) -> Result<Value> {
        let parsed = manifest_bytes.map(A::parse).transpose()?;
        Ok(A::receipt(parsed.as_ref()))
    }

    fn store_artifacts(
        &self,
        db: &Db,
        cas: &CasStore,
        key: &str,
        artifacts: &[(String, Vec<u8>)],
    ) -> Result<()> {
        let outputs = (self.pack_outputs)(artifacts)?;
        A::store_cas(db, cas, key, &outputs)
    }

    fn fetch_artifact(&self, db: &Db, cas: &CasStore, key: &str, role: &str) -> Result<Vec<u8>> {
        A::fetch_cas(db, cas, key, role)
    }

    fn expire_artifacts(&self, db: &Db, key: &str) -> Result<usize> {
        A::expire_cas(db, key)
    }

    fn retained_bytes(&self, db: &Db) -> Result<usize> {
        A::retained_bytes(db)
    }
}

/// Multi-kind adapter registry routing manifests and uploads to distinct profile adapters.
#[derive(Default)]
pub struct AdapterRegistry {
    by_kind: BTreeMap<String, Arc<dyn DynAdapter>>,
    by_profile: BTreeMap<String, Vec<String>>,
}

impl AdapterRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a `DynAdapter`. Rejects empty names or duplicate `kind` registrations.
    pub fn register(&mut self, adapter: Arc<dyn DynAdapter>) -> Result<()> {
        let desc = adapter.descriptor();
        if desc.kind.is_empty() || desc.profile.is_empty() {
            return Err("bad_config");
        }
        if self.by_kind.contains_key(desc.kind) {
            return Err("duplicate_adapter");
        }
        self.by_kind.insert(desc.kind.to_owned(), adapter);
        self.by_profile
            .entry(desc.profile.to_owned())
            .or_default()
            .push(desc.kind.to_owned());
        Ok(())
    }

    pub fn len(&self) -> usize {
        self.by_kind.len()
    }

    pub fn is_empty(&self) -> bool {
        self.by_kind.is_empty()
    }

    pub fn get_by_kind(&self, kind: &str) -> Option<Arc<dyn DynAdapter>> {
        self.by_kind.get(kind).cloned()
    }

    pub fn kinds_for_profile(&self, profile: &str) -> Vec<Arc<dyn DynAdapter>> {
        self.by_profile
            .get(profile)
            .map(|kinds| {
                kinds
                    .iter()
                    .filter_map(|k| self.by_kind.get(k).cloned())
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Strictly parse a manifest JSON object's `"kind"` field and route to the registered adapter.
    pub fn route_manifest(&self, manifest_bytes: &[u8]) -> Result<Arc<dyn DynAdapter>> {
        if !object(manifest_bytes, true) {
            return Err("bad_manifest");
        }
        let val: Value = serde_json::from_slice(manifest_bytes).map_err(|_| "bad_manifest")?;
        let kind = val.get("kind").and_then(Value::as_str).ok_or("bad_manifest")?;
        self.by_kind.get(kind).cloned().ok_or("unsupported_kind")
    }

    pub fn kinds(&self) -> Vec<&'static str> {
        self.by_kind.values().map(|a| a.descriptor().kind).collect()
    }

    pub fn profiles(&self) -> Vec<String> {
        self.by_profile.keys().cloned().collect()
    }

    /// Collect all non-empty adapter DDL schemas in deterministic kind order.
    pub fn schemas(&self) -> Vec<&'static str> {
        self.by_kind
            .values()
            .map(|a| a.descriptor().schema)
            .filter(|s| !s.trim().is_empty())
            .collect()
    }

    pub fn capabilities_json(&self, authority: &str) -> Value {
        let mut adapters = serde_json::Map::new();
        for (kind, adapter) in &self.by_kind {
            let d = adapter.descriptor();
            adapters.insert(
                kind.clone(),
                json!({
                    "profile": d.profile,
                    "roles": d.wire.roles,
                    "outputBytes": d.wire.output,
                    "stagingBytes": d.staging,
                    "casEnabled": d.cas_enabled,
                }),
            );
        }
        json!({
            "authority": authority,
            "protocol": 2,
            "jobKinds": self.kinds(),
            "adapters": adapters,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sqlite::Param::{Blob, Text};

    const WIRE_A: Wire = Wire { uploads: &[("step", 1024)], roles: &["metrics"], output: 1024 };
    const WIRE_B: Wire = Wire { uploads: &[("gcode", 2048)], roles: &["findings"], output: 2048 };

    #[derive(Default)]
    struct AlphaAdapter;
    #[derive(Default)]
    struct BetaAdapter;

    impl Adapter for AlphaAdapter {
        type Manifest = String;
        type Pins = String;
        type Outputs = Vec<u8>;
        const SCHEMA: &'static str = "CREATE TABLE IF NOT EXISTS alpha_out(key TEXT PRIMARY KEY, data BLOB NOT NULL);";
        const STAGING: usize = 4096;
        const WIRE: Wire = WIRE_A;

        fn parse(data: &[u8]) -> Result<String> {
            let v: Value = serde_json::from_slice(data).map_err(|_| "bad_manifest")?;
            if v["kind"] != "alpha.v1" {
                return Err("bad_manifest");
            }
            v["pin"].as_str().map(str::to_owned).ok_or("bad_manifest")
        }
        fn validate(&self, _: &Put, _: &[u8]) -> Result<()> { Ok(()) }
        fn inputs(_: &String) -> Vec<(&str, &str, usize)> { vec![] }
        fn check(pins: &String, m: &String) -> Result<()> {
            if pins == m { Ok(()) } else { Err("pin_mismatch") }
        }
        fn receipt(_: Option<&String>) -> Value { json!({"kind":"alpha.v1"}) }
        fn artifacts(o: &Vec<u8>) -> Vec<(&str, &[u8])> { vec![("metrics", o.as_slice())] }
        fn store(db: &Db, key: &str, out: &Vec<u8>) -> Result<()> {
            db.run("INSERT OR IGNORE INTO alpha_out VALUES(?,?)", &[Text(key), Blob(out)])?;
            Ok(())
        }
        fn fetch(db: &Db, key: &str, _: &str) -> Result<Vec<u8>> {
            db.one("SELECT data FROM alpha_out WHERE key=?", &[Text(key)])?.into_blob()
        }
        fn expire(db: &Db, key: &str) -> Result<usize> {
            db.run("DELETE FROM alpha_out WHERE key=?", &[Text(key)])?;
            Ok(0)
        }
    }

    impl Adapter for BetaAdapter {
        type Manifest = String;
        type Pins = String;
        type Outputs = Vec<u8>;
        const SCHEMA: &'static str = "CREATE TABLE IF NOT EXISTS beta_out(key TEXT PRIMARY KEY, data BLOB NOT NULL);";
        const STAGING: usize = 8192;
        const WIRE: Wire = WIRE_B;

        fn parse(data: &[u8]) -> Result<String> {
            let v: Value = serde_json::from_slice(data).map_err(|_| "bad_manifest")?;
            if v["kind"] != "beta.v1" {
                return Err("bad_manifest");
            }
            v["pin"].as_str().map(str::to_owned).ok_or("bad_manifest")
        }
        fn validate(&self, _: &Put, _: &[u8]) -> Result<()> { Ok(()) }
        fn inputs(_: &String) -> Vec<(&str, &str, usize)> { vec![] }
        fn check(pins: &String, m: &String) -> Result<()> {
            if pins == m { Ok(()) } else { Err("pin_mismatch") }
        }
        fn receipt(_: Option<&String>) -> Value { json!({"kind":"beta.v1"}) }
        fn artifacts(o: &Vec<u8>) -> Vec<(&str, &[u8])> { vec![("findings", o.as_slice())] }
        fn store(db: &Db, key: &str, out: &Vec<u8>) -> Result<()> {
            db.run("INSERT OR IGNORE INTO beta_out VALUES(?,?)", &[Text(key), Blob(out)])?;
            Ok(())
        }
        fn fetch(db: &Db, key: &str, _: &str) -> Result<Vec<u8>> {
            db.one("SELECT data FROM beta_out WHERE key=?", &[Text(key)])?.into_blob()
        }
        fn expire(db: &Db, key: &str) -> Result<usize> {
            db.run("DELETE FROM beta_out WHERE key=?", &[Text(key)])?;
            Ok(0)
        }
    }

    #[test]
    fn registry_routes_distinct_profile_adapters_and_rejects_unknown_or_duplicate_kinds() {
        let mut reg = AdapterRegistry::new();
        let a = Arc::new(TypedAdapterBridge::new("alpha.v1", "cam", AlphaAdapter, |items| {
            Ok(items.first().map(|(_, b)| b.clone()).unwrap_or_default())
        }));
        let b = Arc::new(TypedAdapterBridge::new("beta.v1", "orca-verify", BetaAdapter, |items| {
            Ok(items.first().map(|(_, b)| b.clone()).unwrap_or_default())
        }));
        reg.register(a.clone()).unwrap();
        reg.register(b).unwrap();
        assert_eq!(reg.register(a).err(), Some("duplicate_adapter"));
        assert_eq!(reg.kinds(), vec!["alpha.v1", "beta.v1"]);
        assert_eq!(reg.profiles(), vec!["cam".to_string(), "orca-verify".to_string()]);
        assert_eq!(reg.schemas().len(), 2);

        let m_alpha = br#"{"kind":"alpha.v1","pin":"p1"}"#;
        let routed_a = reg.route_manifest(m_alpha).unwrap();
        assert_eq!(routed_a.descriptor().profile, "cam");
        routed_a.check_pins(&json!("p1"), m_alpha).unwrap();
        assert_eq!(routed_a.check_pins(&json!("wrong"), m_alpha).err(), Some("pin_mismatch"));

        let m_beta = br#"{"kind":"beta.v1","pin":"p2"}"#;
        let routed_b = reg.route_manifest(m_beta).unwrap();
        assert_eq!(routed_b.descriptor().profile, "orca-verify");
        routed_b.check_pins(&json!("p2"), m_beta).unwrap();

        let m_unknown = br#"{"kind":"gamma.v9","pin":"p3"}"#;
        assert_eq!(reg.route_manifest(m_unknown).err(), Some("unsupported_kind"));
    }
}
