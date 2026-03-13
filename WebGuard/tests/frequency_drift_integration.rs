//! Integration tests for the frequency-based automatic benign classification feature.
//!
//! These tests verify that repeated low-anomaly traffic causes valence to drift
//! toward benign, while high-anomaly or high-confidence threats remain unaffected.

use webguard::memory_engine::bdh_memory::{BdhMemory, MemoryTrace, HebbianConnection, EMBED_DIM};

/// Helper: generate a deterministic feature vector from a seed.
fn make_features(seed: f32) -> [f32; EMBED_DIM] {
    let mut f = [0.0f32; EMBED_DIM];
    for i in 0..EMBED_DIM {
        f[i] = ((seed + i as f32) * 0.7).sin();
    }
    f
}

/// I1: Full benign traffic flow -- monotonic valence decrease after threshold.
#[test]
fn test_full_benign_traffic_flow() {
    let mut bdh = BdhMemory::new();
    let features = make_features(1.0);
    let id = bdh.add_trace(features, 0.5);

    let freq_min_hits: u64 = 5;
    let mut prev_valence = 0.5f32;
    let mut threshold_passed = false;

    for i in 0..50 {
        let drift = bdh.apply_frequency_drift(&id, 0.1, freq_min_hits, 0.05, 0.35, 0.1);
        let current_valence = bdh.traces.iter().find(|t| t.id == id).unwrap().valence;

        if (i as u64) < freq_min_hits - 1 {
            // Before threshold: no drift
            assert_eq!(
                drift, 0.0,
                "iteration {}: should have no drift before threshold",
                i
            );
        } else {
            // After threshold: valence should decrease monotonically
            if drift > 0.0 {
                threshold_passed = true;
            }
            if threshold_passed && drift > 0.0 {
                assert!(
                    current_valence <= prev_valence,
                    "iteration {}: valence should decrease monotonically: prev={} current={}",
                    i,
                    prev_valence,
                    current_valence
                );
            }
        }
        prev_valence = current_valence;
    }

    let final_valence = bdh.traces.iter().find(|t| t.id == id).unwrap().valence;
    assert!(
        final_valence < 0.5,
        "after 50 low-anomaly hits, valence should be below initial 0.5, got {}",
        final_valence
    );
}

/// I2: Hebbian propagation of drift -- connected traces also get dampened drift.
#[test]
fn test_hebbian_propagation_of_drift() {
    let mut bdh = BdhMemory::new();
    let features1 = make_features(1.0);
    let features2 = make_features(1.5); // Similar features for Hebbian connection
    let id1 = bdh.add_trace(features1, 0.5);
    let id2 = bdh.add_trace(features2, 0.5);

    // Manually add a HebbianConnection between the two traces
    bdh.hebbian_connections.push(HebbianConnection {
        source_id: id1.clone(),
        target_id: id2.clone(),
        weight: 0.5,
        last_update: 0.0,
    });
    bdh.hebbian_connections.push(HebbianConnection {
        source_id: id2.clone(),
        target_id: id1.clone(),
        weight: 0.5,
        last_update: 0.0,
    });

    let initial_valence2 = bdh.traces.iter().find(|t| t.id == id2).unwrap().valence;

    // Apply drift to trace1 many times
    for _ in 0..50 {
        bdh.apply_frequency_drift(&id1, 0.1, 5, 0.05, 0.35, 0.1);
    }

    let final_valence2 = bdh.traces.iter().find(|t| t.id == id2).unwrap().valence;
    assert!(
        final_valence2 < initial_valence2,
        "trace2 valence should decrease via Hebbian propagation: initial={} final={}",
        initial_valence2,
        final_valence2
    );
}

/// I3: Educated threats (high valence 0.9) are immune to benign drift.
#[test]
fn test_educated_threats_immune() {
    let mut bdh = BdhMemory::new();
    let features = make_features(42.0);
    let id = bdh.add_trace(features, 0.9);

    for _ in 0..200 {
        let drift = bdh.apply_frequency_drift(&id, 0.1, 5, 0.05, 0.35, 0.1);
        assert_eq!(
            drift, 0.0,
            "educated threat (valence 0.9) should be immune to drift"
        );
    }

    let final_valence = bdh.traces.iter().find(|t| t.id == id).unwrap().valence;
    assert!(
        (final_valence - 0.9).abs() < f32::EPSILON,
        "educated threat valence should stay at 0.9, got {}",
        final_valence
    );
}

/// I4: Mixed traffic differentiation -- low-anomaly drifts down, high-anomaly stays.
#[test]
fn test_mixed_traffic_differentiation() {
    let mut bdh = BdhMemory::new();

    // Benign candidate: valence 0.5, low anomaly
    let features_benign = make_features(10.0);
    let id_benign = bdh.add_trace(features_benign, 0.5);

    // Mild threat: valence 0.6, high anomaly score
    let features_threat = make_features(20.0);
    let id_threat = bdh.add_trace(features_threat, 0.6);

    let initial_benign = bdh.traces.iter().find(|t| t.id == id_benign).unwrap().valence;
    let initial_threat = bdh.traces.iter().find(|t| t.id == id_threat).unwrap().valence;

    // Apply drift to benign candidate with low anomaly
    for _ in 0..50 {
        bdh.apply_frequency_drift(&id_benign, 0.1, 5, 0.05, 0.35, 0.1);
    }

    // Apply drift to mild threat with high anomaly (should be mostly gated)
    // Note: With EMA alpha=0.1 and anomaly_score=0.8, it takes a few hits for
    // the avg_anomaly to exceed the gate (0.35), so minimal drift may occur in
    // the first few calls. We verify the net effect is dramatically different.
    for _ in 0..50 {
        bdh.apply_frequency_drift(&id_threat, 0.8, 5, 0.05, 0.35, 0.1);
    }

    let final_benign = bdh.traces.iter().find(|t| t.id == id_benign).unwrap().valence;
    let final_threat = bdh.traces.iter().find(|t| t.id == id_threat).unwrap().valence;

    let benign_drift = initial_benign - final_benign;
    let threat_drift = initial_threat - final_threat;

    assert!(
        final_benign < initial_benign,
        "benign candidate should drift down: initial={} final={}",
        initial_benign,
        final_benign
    );
    // The high-anomaly trace may drift very slightly before EMA gates it,
    // but it should drift dramatically less than the low-anomaly trace.
    assert!(
        benign_drift > threat_drift * 2.0,
        "benign should drift much more than high-anomaly: benign_drift={} threat_drift={}",
        benign_drift,
        threat_drift
    );
}

/// I5: Persistence roundtrip -- hit_count and avg_anomaly survive serde serialization.
///
/// Since PersistedBdhTrace is in the binary crate (not the lib crate), we test the
/// serde roundtrip of MemoryTrace directly, which is the struct that carries the
/// hit_count and avg_anomaly fields through persistence.
#[test]
fn test_persistence_roundtrip() {
    // Create a MemoryTrace with specific hit_count and avg_anomaly
    let trace = MemoryTrace {
        id: "test_trace_42".to_string(),
        vec: make_features(7.0),
        valence: 0.5,
        uses: 10,
        cum_reward: 0.3,
        hebbian_weights: [0.0; EMBED_DIM],
        activation_history: vec![0.1, 0.2, 0.3],
        hit_count: 42,
        avg_anomaly: 0.15,
    };

    // Serialize to JSON
    let json = serde_json::to_string(&trace).expect("MemoryTrace should serialize");

    // Deserialize back
    let restored: MemoryTrace =
        serde_json::from_str(&json).expect("MemoryTrace should deserialize");

    assert_eq!(restored.hit_count, 42, "hit_count should survive roundtrip");
    assert!(
        (restored.avg_anomaly - 0.15).abs() < f32::EPSILON,
        "avg_anomaly should survive roundtrip, got {}",
        restored.avg_anomaly
    );
    assert_eq!(restored.id, "test_trace_42");
    assert_eq!(restored.uses, 10);
    assert!(
        (restored.valence - 0.5).abs() < f32::EPSILON,
        "valence should survive roundtrip"
    );

    // Also verify serde(default) works: deserialize JSON WITHOUT hit_count/avg_anomaly
    let json_without_freq = r#"{
        "id": "trace_no_freq",
        "vec": [0.0,0.0,0.0,0.0,0.0,0.0,0.0,0.0,0.0,0.0,0.0,0.0,0.0,0.0,0.0,0.0,0.0,0.0,0.0,0.0,0.0,0.0,0.0,0.0,0.0,0.0,0.0,0.0,0.0,0.0,0.0,0.0],
        "valence": 0.3,
        "uses": 1,
        "cum_reward": 0.0,
        "hebbian_weights": [0.0,0.0,0.0,0.0,0.0,0.0,0.0,0.0,0.0,0.0,0.0,0.0,0.0,0.0,0.0,0.0,0.0,0.0,0.0,0.0,0.0,0.0,0.0,0.0,0.0,0.0,0.0,0.0,0.0,0.0,0.0,0.0],
        "activation_history": []
    }"#;
    let legacy: MemoryTrace =
        serde_json::from_str(json_without_freq).expect("should deserialize without freq fields");
    assert_eq!(
        legacy.hit_count, 0,
        "missing hit_count should default to 0"
    );
    assert!(
        (legacy.avg_anomaly - 0.0).abs() < f32::EPSILON,
        "missing avg_anomaly should default to 0.0"
    );
}
