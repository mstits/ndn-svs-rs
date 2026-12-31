//! Measure scope. The external codec describes a one-neighbor advertisement.
use ndn_svs_core::{decode_svs_data, encode_svs_data};
use svs_v3_lab::Vector;
fn main() {
    let f: serde_json::Value =
        serde_json::from_str(include_str!("../interop/restart.json")).unwrap();
    for key in ["local", "remote", "merged"] {
        let wire = hex::decode(f["wire"][key].as_str().unwrap()).unwrap();
        let v = Vector::decode(&wire, f["now"].as_u64().unwrap()).unwrap();
        assert_eq!(v.encode().unwrap(), wire);
        let n = Vector::default().reconcile(&v).unwrap().1.len();
        let entries = decode_svs_data(&wire.clone().into()).unwrap();
        let stable = encode_svs_data(&entries) == wire;
        println!(
            "{key}: group pairs={n}, local codec pairs={}, local codec preserves bytes={stable}",
            entries.len()
        );
    }
}
