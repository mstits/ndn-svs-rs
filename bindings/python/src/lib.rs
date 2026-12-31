//! Native Python API. PyO3 converts Vec<u8> to Python bytes.
use pyo3::{exceptions::PyValueError, prelude::*};
use svs_v3_lab::packet;

fn value_error(message: &'static str) -> PyErr {
    PyValueError::new_err(message)
}

#[pyfunction]
fn public_key(seed: &[u8]) -> PyResult<Vec<u8>> {
    Ok(packet::public_key(seed).map_err(value_error)?.to_vec())
}

#[pyfunction]
fn sign_data(
    name: &[u8],
    key_name: &[u8],
    content: &[u8],
    seed: &[u8],
    freshness_ms: u32,
) -> PyResult<Vec<u8>> {
    Ok(
        packet::sign_data(name, key_name, content, seed, freshness_ms)
            .map_err(value_error)?
            .to_vec(),
    )
}

#[pyfunction]
fn verify_data(wire: &[u8], name: &[u8], key_name: &[u8], pin: &[u8]) -> PyResult<Vec<u8>> {
    Ok(packet::verify_data(wire, name, key_name, pin)
        .map_err(value_error)?
        .to_vec())
}

#[pyfunction]
fn interest(name: &[u8], lifetime_ms: u32) -> PyResult<Vec<u8>> {
    Ok(packet::interest(name, lifetime_ms)
        .map_err(value_error)?
        .to_vec())
}

#[pyfunction]
fn publication_name(node: &[u8], group: &[u8], boot: u64, sequence: u64) -> PyResult<Vec<u8>> {
    Ok(packet::publication_name(node, group, boot, sequence)
        .map_err(value_error)?
        .to_vec())
}

#[pyfunction]
fn reconcile_json(local: &[u8], peer: &[u8], now: u64) -> PyResult<String> {
    svs_v3_lab::reconcile_json(local, peer, now).map_err(value_error)
}

#[pymodule]
fn ndn_core(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(public_key, m)?)?;
    m.add_function(wrap_pyfunction!(sign_data, m)?)?;
    m.add_function(wrap_pyfunction!(verify_data, m)?)?;
    m.add_function(wrap_pyfunction!(interest, m)?)?;
    m.add_function(wrap_pyfunction!(publication_name, m)?)?;
    m.add_function(wrap_pyfunction!(reconcile_json, m)?)?;
    Ok(())
}
