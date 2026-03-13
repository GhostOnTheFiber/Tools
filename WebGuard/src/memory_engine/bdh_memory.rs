//! BDH (Bidirectional Hebbian) Memory System
//! Core component of RHLS (Reinforced Hebbian Learning System) that works with
//! PSI (Persistent Semantic Index) to enable experiential learning.
//! CMNN provides synaptic signal inputs with behavioral reward adjustments.

#![allow(dead_code)]

use serde::{Serialize, Deserialize};
use uuid::Uuid;
use crate::eq_iq_regulator::{ExperientialBehavioralRegulator, ContextEvent, FeedbackEvent};

/// Experiential context from memory retrieval with EQ/IQ regulation
#[derive(Debug, Clone)]
pub struct ExperientialContext {
    pub memory_id: String,
    pub similarity: f32,
    pub valence: f32,
    pub experience_type: String,
    pub relevance_score: f32,
    pub eq_iq_regulated: bool,
    pub fear_mitigation_applied: bool,
}

pub const EMBED_DIM: usize = 32;

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct MemoryTrace {
    pub id: String,
    pub vec: [f32; EMBED_DIM],
    pub valence: f32,
    pub uses: u32,
    pub cum_reward: f32,
    pub hebbian_weights: [f32; EMBED_DIM], // Bidirectional Hebbian connection weights
    pub activation_history: Vec<f32>,      // Recent activation levels for temporal Hebbian learning
    #[serde(default)]
    pub hit_count: u64,
    #[serde(default)]
    pub avg_anomaly: f32,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct HebbianConnection {
    pub source_id: String,
    pub target_id: String,
    pub weight: f32,
    pub last_update: f32,
}

/// Temporal trace transition for Gap 5 sequence modeling
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TraceTransition {
    pub from_trace: String,
    pub to_trace: String,
    pub weight: f32,
    pub timestamp: f64,
}

#[derive(Debug)]
pub struct BdhMemory {
    pub traces: Vec<MemoryTrace>,
    pub hebbian_connections: Vec<HebbianConnection>, // Explicit bidirectional connections
    pub hebbian_learning_rate: f32,
    pub decay_rate: f32,
    pub activation_threshold: f32,
    // Enhanced learning parameters
    pub max_memory_size: usize,
    pub memory_pressure_threshold: f32,
    pub learning_rate_decay: f32,
    pub adaptive_threshold: f32,
    pub connection_pruning_threshold: f32,
    pub temporal_window: usize,
    pub meta_learning_rate: f32,
    pub performance_history: Vec<f32>,
    // EQ/IQ Balanced Reward System
    pub eq_iq_regulator: ExperientialBehavioralRegulator,
    // Gap 5: Temporal Sequence Modeling
    pub trace_transitions: Vec<TraceTransition>,
    pub last_trace_id: Option<String>,
    pub temporal_sequence: Vec<(String, f64)>,  // (trace_id, timestamp)
    pub max_temporal_sequence: usize,
    pub transition_decay: f32,
}

impl BdhMemory {
    pub fn new() -> Self { 
        Self { 
            traces: Vec::new(),
            hebbian_connections: Vec::new(),
            hebbian_learning_rate: 0.05,  // Increased from 0.01 for faster learning
            decay_rate: 0.002,            // Slightly increased decay to prevent saturation
            activation_threshold: 0.3,    // Lowered from 0.5 for more connections
            // Enhanced learning parameters
            max_memory_size: 1000,        // Dynamic memory limit
            memory_pressure_threshold: 0.8, // Start pruning at 80% capacity
            learning_rate_decay: 0.995,   // Gradual learning rate decay
            adaptive_threshold: 0.3,      // Adaptive activation threshold
            connection_pruning_threshold: 0.01, // Prune weak connections
            temporal_window: 50,          // Window for temporal pattern analysis
            meta_learning_rate: 0.001,    // Rate for meta-parameter adaptation
            performance_history: Vec::new(),
            // Initialize EQ/IQ regulator with balanced parameters (α=0.6, β=0.4)
            eq_iq_regulator: ExperientialBehavioralRegulator::new(0.6, 0.4, 0.01),
            // Gap 5: Temporal Sequence Modeling initialization
            trace_transitions: Vec::new(),
            last_trace_id: None,
            temporal_sequence: Vec::new(),
            max_temporal_sequence: 20,
            transition_decay: 0.95,
        } 
    }

    pub fn add_trace(&mut self, vec: [f32; EMBED_DIM], valence: f32) -> String {
        // Check memory pressure and perform PSI-guided pruning if needed
        self.manage_memory_pressure();
        
        let id = Uuid::new_v4().to_string();
        let trace = MemoryTrace {
            id: id.clone(),
            vec,
            valence,
            uses: 1,
            cum_reward: valence,
            hebbian_weights: [0.0; EMBED_DIM], // Initialize Hebbian weights
            activation_history: vec![valence.abs()], // Initialize with current activation
            hit_count: 0,
            avg_anomaly: 0.0,
        };

        // Create bidirectional Hebbian connections with existing traces
        self.create_hebbian_connections(&id, &vec, valence);
        
        self.traces.push(trace);
        
        // Adaptive threshold adjustment based on memory growth
        self.adapt_learning_parameters();
        
        id
    }

    pub fn retrieve_similar(&self, q: &[f32; EMBED_DIM], top_k: usize) -> Vec<(&MemoryTrace, f32)> {
        let mut out: Vec<(&MemoryTrace, f32)> = self.traces.iter()
            .map(|t| {
                let base_similarity = cosine_sim(&t.vec, q);
                let hebbian_boost = self.calculate_hebbian_boost(&t.id, q);
                let enhanced_similarity = base_similarity + hebbian_boost;
                (t, enhanced_similarity)
            })
            .collect();
        out.sort_by(|a,b| b.1.partial_cmp(&a.1).unwrap());
        out.into_iter().take(top_k).collect()
    }
    
    /// Calculate Hebbian connection boost for retrieval
    fn calculate_hebbian_boost(&self, trace_id: &str, query: &[f32; EMBED_DIM]) -> f32 {
        let mut boost = 0.0;
        
        // Find trace's Hebbian weights
        if let Some(trace) = self.traces.iter().find(|t| t.id == trace_id) {
            // Self-reinforcement boost from trace's own Hebbian weights
            for i in 0..EMBED_DIM {
                boost += trace.hebbian_weights[i] * query[i].abs() * 0.1; // Scale factor
            }
        }
        
        // Connection-based boost from other traces
        for conn in &self.hebbian_connections {
            if conn.target_id == trace_id {
                // This trace is a target, get boost from source activation
                let source_activation = self.get_trace_activation(&conn.source_id);
                boost += conn.weight * source_activation * 0.05; // Scale factor
            }
        }
        
        boost.max(-0.3).min(0.3) // Clamp boost to prevent overwhelming base similarity
    }

    /// EQ/IQ Balanced Reinforced Hebbian Learning: Updates both valence and Hebbian weights based on balanced reward
    pub fn reward_update(&mut self, id: &str, reward: f32, eta: f32) {
        self.reward_update_with_context(id, reward, eta, 0.5, 0.2, 0.8, 0.9);
    }

    /// Enhanced reward update with EQ/IQ context
    pub fn reward_update_with_context(
        &mut self, 
        id: &str, 
        reward: f32, 
        eta: f32,
        context_stability: f32,
        threat_level: f32,
        predicted_threat: f32,
        actual_threat: f32,
    ) {
        if let Some(trace_idx) = self.traces.iter().position(|x| x.id == id) {
            let activation = reward.abs();
            let trace_id = self.traces[trace_idx].id.clone();
            
            // Create context and feedback events for EQ/IQ calculation
            let context = ContextEvent {
                timestamp: std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_secs_f64(),
                context_stability,
                threat_level,
                response_appropriateness: if reward > 0.0 { 0.8 } else { 0.3 },
            };

            let feedback = FeedbackEvent {
                timestamp: context.timestamp,
                predicted_threat,
                actual_threat,
                accuracy: 1.0 - (predicted_threat - actual_threat).abs(),
            };

            // Calculate EQ/IQ balanced reward
            let eq_iq_balance = self.eq_iq_regulator.calculate_eq_iq_balance(&context, &feedback);
            let balanced_reward = reward * eq_iq_balance.balance;
            
            // FIXED: Traditional reward update with EQ/IQ balance and valence stabilization
            {
                let trace = &mut self.traces[trace_idx];
                trace.cum_reward += balanced_reward;
                
                // FIXED: More conservative valence update to prevent extreme swings
                let valence_learning_rate = eta * 0.5; // Reduce valence learning rate
                let valence_delta = valence_learning_rate * (balanced_reward - trace.valence);
                trace.valence = (trace.valence + valence_delta).max(-1.0).min(1.0); // Clamp valence
                trace.uses += 1;
                
                // Update activation history for temporal Hebbian learning
                trace.activation_history.push(activation);
                if trace.activation_history.len() > 10 {
                    trace.activation_history.remove(0); // Keep only recent history
                }
            }
            
            // EQ/IQ Balanced Hebbian Learning: Modulate Hebbian weight updates by balanced reward
            self.hebbian_update_with_eq_iq_reinforcement(&trace_id, balanced_reward, activation, &eq_iq_balance);
        }
    }

    /// Apply frequency-based benign drift to a matched trace.
    ///
    /// Called when a request matches an existing trace (familiar path).
    /// Increments hit_count, updates running anomaly average, and if the
    /// trace has enough low-anomaly hits, nudges valence toward benign.
    ///
    /// Returns the drift amount applied (0.0 if gated).
    pub fn apply_frequency_drift(
        &mut self,
        trace_id: &str,
        anomaly_score: f32,
        freq_min_hits: u64,
        freq_max_drift: f32,
        freq_anomaly_gate: f32,
        freq_anomaly_alpha: f32,
    ) -> f32 {
        // Find the trace
        let trace_idx = match self.traces.iter().position(|t| t.id == trace_id) {
            Some(idx) => idx,
            None => return 0.0,
        };

        // 1. Always increment hit_count
        self.traces[trace_idx].hit_count += 1;
        let hit_count = self.traces[trace_idx].hit_count;

        // 2. Update avg_anomaly via EMA
        let old_avg = self.traces[trace_idx].avg_anomaly;
        self.traces[trace_idx].avg_anomaly = freq_anomaly_alpha * anomaly_score + (1.0 - freq_anomaly_alpha) * old_avg;
        let avg_anomaly = self.traces[trace_idx].avg_anomaly;

        // 3. Gate: high anomaly average
        if avg_anomaly > freq_anomaly_gate {
            return 0.0;
        }

        // 4. Gate: not enough hits yet
        if hit_count < freq_min_hits {
            return 0.0;
        }

        // 5. Gate: already benign enough
        if self.traces[trace_idx].valence < -0.3 {
            return 0.0;
        }

        // 6. Immunity: high-confidence threats resist drift
        if self.traces[trace_idx].valence > 0.8 {
            return 0.0;
        }

        // 7. Logarithmic drift: saturates as hit_count grows
        let log_drift = freq_max_drift * (hit_count as f32).ln() / ((hit_count + 50) as f32).ln();

        // 8. Scale by remaining room (closer to 0.0 valence = less drift)
        let current_valence = self.traces[trace_idx].valence;
        let drift = log_drift * current_valence.max(0.0);

        // 9. Subtract from valence (drift toward benign = decrease valence)
        self.traces[trace_idx].valence -= drift;

        // 10. Clamp valence
        self.traces[trace_idx].valence = self.traces[trace_idx].valence.max(-1.0).min(1.0);

        // 11. Dampened Hebbian propagation (10%): connected traces with low anomaly also get nudged
        let dampened_drift = drift * 0.1;
        if dampened_drift > 0.0 {
            let connected_ids: Vec<String> = self.hebbian_connections.iter()
                .filter(|conn| conn.source_id == trace_id || conn.target_id == trace_id)
                .map(|conn| {
                    if conn.source_id == trace_id {
                        conn.target_id.clone()
                    } else {
                        conn.source_id.clone()
                    }
                })
                .collect();

            for connected_id in connected_ids {
                if let Some(connected_trace) = self.traces.iter_mut().find(|t| t.id == connected_id) {
                    if connected_trace.avg_anomaly <= freq_anomaly_gate
                        && connected_trace.valence > -0.3
                        && connected_trace.valence <= 0.8
                    {
                        connected_trace.valence -= dampened_drift;
                        connected_trace.valence = connected_trace.valence.max(-1.0).min(1.0);
                    }
                }
            }
        }

        drift
    }

    /// EQ/IQ Balanced Bidirectional Hebbian Learning: "Neurons that fire together, wire together" with emotional and intellectual balance
    fn hebbian_update_with_eq_iq_reinforcement(&mut self, trace_id: &str, reward: f32, activation: f32, eq_iq_balance: &crate::eq_iq_regulator::EQIQBalance) {
        // FIXED: Reduce learning rate to prevent over-learning and add reward sign consideration
        let base_learning_rate = self.hebbian_learning_rate * 0.3; // Reduce by 70% to prevent over-learning
        let reward_modulation = if reward > 0.0 { 1.0 + reward * 0.5 } else { 1.0 - reward.abs() * 0.3 };
        let learning_rate = base_learning_rate * reward_modulation * eq_iq_balance.balance;
        
        // Find all connections involving this trace
        let mut connections_to_update = Vec::new();
        
        for (i, conn) in self.hebbian_connections.iter().enumerate() {
            if conn.source_id == trace_id || conn.target_id == trace_id {
                connections_to_update.push(i);
            }
        }
        
        // Update bidirectional Hebbian connections
        for conn_idx in connections_to_update {
            let (source_id, target_id) = {
                let conn = &self.hebbian_connections[conn_idx];
                (conn.source_id.clone(), conn.target_id.clone())
            };
            
            // Get activation levels of both connected traces
            let source_activation = self.get_trace_activation(&source_id);
            let target_activation = self.get_trace_activation(&target_id);
            
            // Now update the connection
            let conn = &mut self.hebbian_connections[conn_idx];
            
            // EQ/IQ Balanced Hebbian rule: Δw = η * (xi * yj) * (α * EQ + β * IQ) * reward_sign
            let hebbian_delta = self.eq_iq_regulator.bidirectional_hebbian_update(
                source_activation, 
                target_activation, 
                eq_iq_balance.eq, 
                eq_iq_balance.iq
            );
            
            // FIXED: Apply reward sign to Hebbian learning - positive rewards strengthen, negative weaken
            let signed_delta = hebbian_delta * reward.signum() * learning_rate;
            conn.weight += signed_delta;
            
            // Apply weight decay to prevent unbounded growth
            conn.weight *= 1.0 - self.decay_rate;
            
            // FIXED: Tighter weight bounds to prevent extreme values
            conn.weight = conn.weight.max(-1.0).min(1.0);
            
            conn.last_update = reward;
        }
        
        // Update the trace's own Hebbian weights based on its vector and reward
        if let Some(trace) = self.traces.iter_mut().find(|t| t.id == trace_id) {
            for i in 0..EMBED_DIM {
                // FIXED: EQ/IQ Balanced Self-reinforcement with reward sign consideration
                let dimension_activity = trace.vec[i].abs();
                let hebbian_delta = self.eq_iq_regulator.bidirectional_hebbian_update(
                    dimension_activity, 
                    activation, 
                    eq_iq_balance.eq, 
                    eq_iq_balance.iq
                );
                
                // FIXED: Apply reward sign and reduced learning rate to self-weights
                let signed_delta = hebbian_delta * reward.signum() * learning_rate;
                trace.hebbian_weights[i] += signed_delta;
                
                // Apply decay
                trace.hebbian_weights[i] *= 1.0 - self.decay_rate;
                // FIXED: Consistent bounds with connection weights
                trace.hebbian_weights[i] = trace.hebbian_weights[i].max(-1.0).min(1.0);
            }
        }
    }
    
    fn get_trace_activation(&self, trace_id: &str) -> f32 {
        if let Some(trace) = self.traces.iter().find(|t| t.id == trace_id) {
            // Use recent average activation
            if trace.activation_history.is_empty() {
                trace.valence.abs()
            } else {
                trace.activation_history.iter().sum::<f32>() / trace.activation_history.len() as f32
            }
        } else {
            0.0
        }
    }
    
    pub fn promote_candidates(&self, threshold: f32) -> Vec<&MemoryTrace> {
        self.traces.iter().filter(|t| t.cum_reward.abs() >= threshold).collect()
    }

    pub fn max_similarity(&self, q: &[f32; EMBED_DIM]) -> f32 {
        self.traces.iter().map(|t| cosine_sim(&t.vec, q)).fold(0.0, |a,b| a.max(b))
    }
    
    /// Find the most similar trace to the query vector
    /// Returns (index, similarity, current_valence)
    pub fn find_most_similar_trace(&self, q: &[f32; EMBED_DIM]) -> (usize, f32, f32) {
        let mut best_idx = 0;
        let mut best_sim = 0.0f32;
        let mut best_valence = 0.0f32;
        
        for (idx, trace) in self.traces.iter().enumerate() {
            let sim = cosine_sim(&trace.vec, q);
            if sim > best_sim {
                best_sim = sim;
                best_idx = idx;
                best_valence = trace.valence;
            }
        }
        
        (best_idx, best_sim, best_valence)
    }
    
    /// Find the most similar trace of the SAME TYPE (benign or threat)
    /// This prevents cross-contamination between benign and threat patterns
    /// target_valence: 0.0 = looking for benign, 1.0 = looking for threat
    pub fn find_most_similar_trace_of_type(&self, q: &[f32; EMBED_DIM], target_valence: f32) -> (usize, f32, f32) {
        let mut best_idx = 0;
        let mut best_sim = 0.0f32;
        let mut best_valence = 0.0f32;
        
        // Determine if looking for benign (valence < 0.5) or threat (valence >= 0.5)
        let is_looking_for_threat = target_valence > 0.5;
        
        for (idx, trace) in self.traces.iter().enumerate() {
            let trace_is_threat = trace.valence > 0.5;
            
            // Only consider traces of the same type
            if trace_is_threat == is_looking_for_threat {
                let sim = cosine_sim(&trace.vec, q);
                if sim > best_sim {
                    best_sim = sim;
                    best_idx = idx;
                    best_valence = trace.valence;
                }
            }
        }
        
        (best_idx, best_sim, best_valence)
    }
    
    /// Reinforce an existing trace by adjusting its valence
    /// This is the key mechanism for learning from errors:
    /// - Positive delta moves toward threat (1.0)
    /// - Negative delta moves toward benign (0.0)
    pub fn reinforce_trace(&mut self, trace_idx: usize, valence_delta: f32) {
        if trace_idx < self.traces.len() {
            let trace = &mut self.traces[trace_idx];
            trace.valence = (trace.valence + valence_delta).max(0.0).min(1.0);
            trace.uses += 1;  // Track reinforcement count
            trace.cum_reward += valence_delta;  // Track cumulative adjustment
        }
    }
    
    /// Pure experiential threat similarity - NO hard-coded feature interpretation
    /// 
    /// SELF-LEARNING: Uses ALL features equally. The system learns which features
    /// matter through experience, not through pre-defined assumptions about which
    /// features indicate attacks.
    /// Differential threat similarity with Hebbian consensus (Gap 1 enhancement)
    /// 
    /// This method uses two complementary signals:
    /// 1. Distance-based differential (original method)
    /// 2. Hebbian consensus signal from learned associations
    pub fn differential_threat_similarity(&self, q: &[f32; EMBED_DIM]) -> f32 {
        self.differential_threat_similarity_with_hebbian(q, true)
    }
    
    /// Core implementation with optional Hebbian activation
    pub fn differential_threat_similarity_with_hebbian(&self, q: &[f32; EMBED_DIM], use_hebbian: bool) -> f32 {
        if self.traces.is_empty() {
            // No experience yet - return neutral (slightly suspicious for security)
            return 0.3;
        }
        
        // =====================================================
        // Signal 1: Distance-based differential (original method)
        // =====================================================
        
        // Calculate distance to threat patterns (valence > 0.5)
        let min_threat_dist = self.traces.iter()
            .filter(|t| t.valence > 0.5)
            .map(|t| {
                let dist: f32 = (0..EMBED_DIM).map(|i| (q[i] - t.vec[i]).powi(2)).sum();
                dist.sqrt()
            })
            .fold(f32::INFINITY, |a, b| a.min(b));
        
        // Calculate distance to benign patterns (valence <= 0.5)
        let min_benign_dist = self.traces.iter()
            .filter(|t| t.valence <= 0.5)
            .map(|t| {
                let dist: f32 = (0..EMBED_DIM).map(|i| (q[i] - t.vec[i]).powi(2)).sum();
                dist.sqrt()
            })
            .fold(f32::INFINITY, |a, b| a.min(b));
        
        // Handle edge cases - SECURITY-FIRST: Unknown patterns are suspicious
        if min_threat_dist == f32::INFINITY && min_benign_dist == f32::INFINITY {
            return 0.4;
        }
        
        let distance_score = if min_threat_dist == f32::INFINITY {
            if min_benign_dist < 0.5 { 0.15 } else { 0.35 }
        } else if min_benign_dist == f32::INFINITY {
            if min_threat_dist < 0.5 { 0.85 } else { 0.5 }
        } else {
            let threat_proximity = 1.0 / (min_threat_dist + 0.1);
            let benign_proximity = 1.0 / (min_benign_dist + 0.1);
            threat_proximity / (threat_proximity + benign_proximity)
        };
        
        // =====================================================
        // Signal 2: Hebbian consensus (Gap 1 enhancement)
        // =====================================================
        let hebbian_signal = if use_hebbian {
            self.compute_hebbian_consensus(q)
        } else {
            0.0
        };
        
        // =====================================================
        // Combine signals
        // =====================================================
        let n_trained = self.traces.iter().filter(|t| t.uses > 2).count();
        
        let combined_score = if n_trained > 10 && use_hebbian && hebbian_signal.abs() > 0.01 {
            // Blend Hebbian signal with distance score
            let hebbian_blend = (n_trained as f32 / 100.0).min(0.4);
            distance_score * (1.0 - hebbian_blend) + (hebbian_signal + 0.5) * hebbian_blend
        } else {
            distance_score
        };
        
        // Apply security-first bias
        if combined_score > 0.4 && combined_score < 0.6 {
            (combined_score + 0.1).min(0.65)
        } else if combined_score > 0.5 {
            (0.5 + (combined_score - 0.5) * 1.3).min(1.0)
        } else {
            combined_score
        }
    }
    
    /// Compute Hebbian consensus from learned weight matrices (Gap 1)
    fn compute_hebbian_consensus(&self, q: &[f32; EMBED_DIM]) -> f32 {
        let mut hebbian_votes: Vec<f32> = Vec::new();
        let mut hebbian_weights: Vec<f32> = Vec::new();
        
        for trace in &self.traces {
            // Calculate Hebbian weight magnitude
            let w_norm: f32 = trace.hebbian_weights.iter().map(|w| w * w).sum::<f32>().sqrt();
            if w_norm < 1e-6 {
                continue;
            }
            
            // Hebbian activation: how strongly does this trace's learned pattern activate?
            let activation: f32 = (0..EMBED_DIM)
                .map(|i| q[i] * trace.hebbian_weights[i] * trace.vec[i])
                .sum();
            let normalized_activation = activation / (w_norm + 1e-8);
            
            // Weight by: learning amount, similarity, valence strength
            let learning_weight = (trace.uses as f32 / 5.0).min(1.0);
            let similarity = cosine_sim(&trace.vec, q);
            let valence_weight = trace.valence.abs();
            
            let combined_weight = learning_weight * similarity * valence_weight;
            
            if combined_weight > 0.01 {
                // Vote: activation sign * valence gives threat prediction
                let vote = (normalized_activation * 3.0).tanh() * trace.valence;
                hebbian_votes.push(vote);
                hebbian_weights.push(combined_weight);
            }
        }
        
        if hebbian_weights.is_empty() {
            return 0.0;
        }
        
        let total_weight: f32 = hebbian_weights.iter().sum();
        hebbian_votes.iter()
            .zip(hebbian_weights.iter())
            .map(|(v, w)| v * w)
            .sum::<f32>() / total_weight
    }
    
    /// Weighted threat similarity incorporating cumulative reward history
    /// Patterns that have been repeatedly validated get stronger influence
    pub fn reward_weighted_threat_similarity(&self, q: &[f32; EMBED_DIM]) -> f32 {
        if self.traces.is_empty() {
            return 0.0;
        }
        
        let mut weighted_threat_sum = 0.0f32;
        let mut weighted_benign_sum = 0.0f32;
        let mut threat_weight_total = 0.0f32;
        let mut benign_weight_total = 0.0f32;
        
        for trace in &self.traces {
            let sim = cosine_sim(&trace.vec, q);
            // Use cumulative reward as confidence weight (more uses = more reliable)
            let confidence = (trace.uses as f32).sqrt().min(10.0) / 10.0;
            
            if trace.valence > 0.5 {
                // Threat pattern
                weighted_threat_sum += sim * confidence;
                threat_weight_total += confidence;
            } else {
                // Benign pattern
                weighted_benign_sum += sim * confidence;
                benign_weight_total += confidence;
            }
        }
        
        let avg_threat_sim = if threat_weight_total > 0.0 {
            weighted_threat_sum / threat_weight_total
        } else {
            0.0
        };
        
        let avg_benign_sim = if benign_weight_total > 0.0 {
            weighted_benign_sum / benign_weight_total
        } else {
            0.0
        };
        
        // Differential with reward weighting
        (avg_threat_sim - avg_benign_sim * 0.8).max(0.0).min(1.0)
    }

    pub fn add_mesh_trace(&mut self, vec: [f32; EMBED_DIM], valence: f32) -> String {
        let id = format!("mesh_{}", Uuid::new_v4().to_string()[..8].to_string());
        let trace = MemoryTrace {
            id: id.clone(),
            vec,
            valence,
            uses: 1,
            cum_reward: valence,
            hebbian_weights: [0.0; EMBED_DIM], // Initialize Hebbian weights
            activation_history: vec![valence.abs()], // Initialize with current activation
            hit_count: 0,
            avg_anomaly: 0.0,
        };
        
        // Create Hebbian connections for mesh traces too
        self.create_hebbian_connections(&id, &vec, valence);
        
        self.traces.push(trace);
        id
    }

    pub fn get_trace_count(&self) -> usize {
        self.traces.len()
    }

    pub fn get_average_valence(&self) -> f32 {
        if self.traces.is_empty() {
            0.0
        } else {
            self.traces.iter().map(|t| t.valence).sum::<f32>() / self.traces.len() as f32
        }
    }
    
    pub fn get_hebbian_stats(&self) -> (usize, f32, f32) {
        let connection_count = self.hebbian_connections.len();
        let avg_weight = if connection_count > 0 {
            self.hebbian_connections.iter().map(|c| c.weight).sum::<f32>() / connection_count as f32
        } else {
            0.0
        };
        
        let avg_self_weight = if !self.traces.is_empty() {
            let total_self_weight: f32 = self.traces.iter()
                .map(|t| t.hebbian_weights.iter().map(|w| w.abs()).sum::<f32>())
                .sum();
            total_self_weight / (self.traces.len() as f32 * EMBED_DIM as f32)
        } else {
            0.0
        };
        
        (connection_count, avg_weight, avg_self_weight)
    }



    pub fn get_learning_event_count(&self) -> u64 {
        // Approximate learning events from trace usage
        self.traces.iter().map(|t| t.uses as u64).sum()
    }

    pub fn get_accuracy_score(&self) -> f32 {
        // Calculate accuracy based on valence consistency
        if self.traces.is_empty() {
            return 0.5;
        }
        
        let positive_valence_count = self.traces.iter().filter(|t| t.valence > 0.0).count();
        let total_traces = self.traces.len();
        
        // Simple accuracy approximation based on valence distribution
        let balance = (positive_valence_count as f32) / (total_traces as f32);
        1.0 - (balance - 0.5).abs() * 2.0 // Higher score for balanced valence
    }
    
    pub fn get_strongest_connections(&self, limit: usize) -> Vec<&HebbianConnection> {
        let mut connections: Vec<&HebbianConnection> = self.hebbian_connections.iter().collect();
        connections.sort_by(|a, b| b.weight.abs().partial_cmp(&a.weight.abs()).unwrap());
        connections.into_iter().take(limit).collect()
    }
    
    /// PSI-guided memory management to prevent exhaustion
    fn manage_memory_pressure(&mut self) {
        let memory_usage = self.traces.len() as f32 / self.max_memory_size as f32;
        
        if memory_usage > self.memory_pressure_threshold {
            // Calculate memory pressure level
            let pressure_level = (memory_usage - self.memory_pressure_threshold) / 
                                (1.0 - self.memory_pressure_threshold);
            
            // Prune least useful traces based on multiple criteria
            self.prune_memory_traces(pressure_level);
            
            // Prune weak Hebbian connections
            self.prune_weak_connections();
            
            // Adjust learning parameters to be more selective
            self.adaptive_threshold *= 1.0 + (pressure_level * 0.1);
            self.hebbian_learning_rate *= 0.95; // Reduce learning rate under pressure
        }
    }
    
    /// Intelligent memory pruning using PSI principles
    fn prune_memory_traces(&mut self, pressure_level: f32) {
        let target_removal_count = ((self.traces.len() as f32) * pressure_level * 0.2) as usize;
        
        if target_removal_count == 0 {
            return;
        }
        
        // Score traces for removal (lower score = more likely to be removed)
        let mut trace_scores: Vec<(usize, f32)> = self.traces.iter().enumerate()
            .map(|(idx, trace)| {
                let utility_score = self.calculate_trace_utility(trace);
                (idx, utility_score)
            })
            .collect();
        
        // Sort by utility score (ascending - worst first)
        trace_scores.sort_by(|a, b| a.1.partial_cmp(&b.1).unwrap());
        
        // Remove the least useful traces
        let mut indices_to_remove: Vec<usize> = trace_scores.iter()
            .take(target_removal_count)
            .map(|(idx, _)| *idx)
            .collect();
        
        // Sort indices in descending order to remove from back to front
        indices_to_remove.sort_by(|a, b| b.cmp(a));
        
        for idx in indices_to_remove {
            let removed_trace = self.traces.remove(idx);
            // Also remove associated Hebbian connections
            self.remove_connections_for_trace(&removed_trace.id);
        }
    }
    
    /// Calculate utility score for a memory trace (higher = more useful)
    fn calculate_trace_utility(&self, trace: &MemoryTrace) -> f32 {
        let recency_factor = 1.0; // Could be enhanced with timestamp
        let usage_factor = (trace.uses as f32).ln_1p(); // Logarithmic usage scaling
        let reward_factor = trace.cum_reward.abs();
        let connection_factor = self.count_connections_for_trace(&trace.id) as f32;
        let activation_factor = if trace.activation_history.is_empty() {
            0.0
        } else {
            trace.activation_history.iter().sum::<f32>() / trace.activation_history.len() as f32
        };
        
        let hit_count_factor = (trace.hit_count as f32).ln_1p() * 0.1;

        // Weighted combination of factors
        recency_factor * 0.2 +
        usage_factor * 0.3 +
        reward_factor * 0.2 +
        connection_factor * 0.2 +
        activation_factor * 0.1 +
        hit_count_factor
    }
    
    /// Count Hebbian connections for a specific trace
    fn count_connections_for_trace(&self, trace_id: &str) -> usize {
        self.hebbian_connections.iter()
            .filter(|conn| conn.source_id == trace_id || conn.target_id == trace_id)
            .count()
    }
    
    /// Remove all Hebbian connections associated with a trace
    fn remove_connections_for_trace(&mut self, trace_id: &str) {
        self.hebbian_connections.retain(|conn| 
            conn.source_id != trace_id && conn.target_id != trace_id
        );
    }
    
    /// Prune weak Hebbian connections
    fn prune_weak_connections(&mut self) {
        let initial_count = self.hebbian_connections.len();
        
        self.hebbian_connections.retain(|conn| 
            conn.weight.abs() > self.connection_pruning_threshold
        );
        
        let pruned_count = initial_count - self.hebbian_connections.len();
        
        // Adjust pruning threshold based on pruning effectiveness
        if pruned_count == 0 {
            self.connection_pruning_threshold *= 0.9; // Lower threshold if no pruning occurred
        } else if pruned_count > initial_count / 4 {
            self.connection_pruning_threshold *= 1.1; // Raise threshold if too much pruning
        }
    }
    
    /// Adaptive learning parameter adjustment
    fn adapt_learning_parameters(&mut self) {
        // Decay learning rate over time to stabilize learning
        self.hebbian_learning_rate *= self.learning_rate_decay;
        
        // Adapt activation threshold based on connection density
        let connection_density = self.hebbian_connections.len() as f32 / 
                                (self.traces.len() as f32).max(1.0);
        
        if connection_density > 2.0 {
            // Too many connections, raise threshold
            self.adaptive_threshold *= 1.01;
        } else if connection_density < 0.5 {
            // Too few connections, lower threshold
            self.adaptive_threshold *= 0.99;
        }
        
        // Clamp threshold to reasonable bounds
        self.adaptive_threshold = self.adaptive_threshold.max(0.1).min(0.8);
        self.activation_threshold = self.adaptive_threshold;
    }
    
    /// Meta-learning: adjust parameters based on performance feedback
    pub fn meta_learning_update(&mut self, performance_score: f32) {
        self.performance_history.push(performance_score);
        
        // Keep only recent performance history
        if self.performance_history.len() > self.temporal_window {
            self.performance_history.remove(0);
        }
        
        if self.performance_history.len() >= 10 {
            let recent_avg = self.performance_history.iter()
                .rev().take(5).sum::<f32>() / 5.0;
            let older_avg = self.performance_history.iter()
                .rev().skip(5).take(5).sum::<f32>() / 5.0;
            
            let performance_trend = recent_avg - older_avg;
            
            // Adjust learning parameters based on performance trend
            if performance_trend > 0.01 {
                // Performance improving, maintain current settings
                self.hebbian_learning_rate *= 1.001;
            } else if performance_trend < -0.01 {
                // Performance declining, adjust parameters
                self.hebbian_learning_rate *= 0.999;
                self.adaptive_threshold *= 0.99;
            }
            
            // Clamp parameters to reasonable bounds
            self.hebbian_learning_rate = self.hebbian_learning_rate.max(0.001).min(0.1);
        }
    }
    
    /// Enhanced connection creation with temporal awareness
    fn create_hebbian_connections(&mut self, new_trace_id: &str, new_vec: &[f32; EMBED_DIM], valence: f32) {
        let mut connections_created = 0;
        let max_new_connections = 10; // Limit connections per new trace
        
        // Create connections with existing traces that are sufficiently similar
        for existing_trace in &self.traces {
            if connections_created >= max_new_connections {
                break;
            }
            
            let similarity = cosine_sim(&existing_trace.vec, new_vec);
            
            // Enhanced connection criteria
            let valence_compatibility = if valence * existing_trace.valence > 0.0 {
                1.0 // Same sign valences are more compatible
            } else {
                0.7 // Different sign valences are less compatible
            };
            
            let connection_threshold = self.activation_threshold * valence_compatibility;
            
            if similarity > connection_threshold {
                // Create bidirectional connections with adaptive weights
                let base_weight = similarity * self.hebbian_learning_rate;
                let valence_modulated_weight = base_weight * (1.0 + valence.abs() * 0.1);
                
                let forward_conn = HebbianConnection {
                    source_id: existing_trace.id.clone(),
                    target_id: new_trace_id.to_string(),
                    weight: valence_modulated_weight,
                    last_update: 0.0,
                };
                
                let backward_conn = HebbianConnection {
                    source_id: new_trace_id.to_string(),
                    target_id: existing_trace.id.clone(),
                    weight: valence_modulated_weight,
                    last_update: 0.0,
                };
                
                self.hebbian_connections.push(forward_conn);
                self.hebbian_connections.push(backward_conn);
                connections_created += 1;
            }
        }
    }
    
    /// Get comprehensive memory statistics for monitoring
    pub fn get_memory_stats(&self) -> MemoryStats {
        let (connection_count, avg_weight, avg_self_weight) = self.get_hebbian_stats();
        let memory_usage = self.traces.len() as f32 / self.max_memory_size as f32;
        
        MemoryStats {
            trace_count: self.traces.len(),
            connection_count,
            memory_usage,
            avg_connection_weight: avg_weight,
            avg_self_weight,
            learning_rate: self.hebbian_learning_rate,
            activation_threshold: self.activation_threshold,
            performance_trend: self.calculate_performance_trend(),
        }
    }
    
    fn calculate_performance_trend(&self) -> f32 {
        if self.performance_history.len() < 6 {
            return 0.0;
        }
        
        let recent = self.performance_history.iter().rev().take(3).sum::<f32>() / 3.0;
        let older = self.performance_history.iter().rev().skip(3).take(3).sum::<f32>() / 3.0;
        recent - older
    }

    /// Get EQ/IQ regulator statistics
    pub fn get_eq_iq_stats(&self) -> std::collections::HashMap<String, f32> {
        self.eq_iq_regulator.get_stats()
    }

    /// Adapt EQ/IQ parameters based on system performance
    pub fn adapt_eq_iq_parameters(&mut self, performance_feedback: f32) {
        self.eq_iq_regulator.adapt_parameters(performance_feedback);
    }

    /// Get connection count for statistics
    pub fn get_connection_count(&self) -> usize {
        self.hebbian_connections.len()
    }

    /// Calculate similarity to existing traces
    pub fn calculate_similarity(&self, embedding: &[f32; EMBED_DIM]) -> Result<f32, Box<dyn std::error::Error>> {
        if self.traces.is_empty() {
            return Ok(0.0);
        }

        let mut max_similarity: f32 = 0.0;
        for trace in &self.traces {
            let similarity = cosine_sim(embedding, &trace.vec);
            max_similarity = max_similarity.max(similarity);
        }

        Ok(max_similarity)
    }

    /// Store a new memory trace
    pub fn store_trace(&mut self, embedding: [f32; EMBED_DIM], similarity: f32, valence: f32) -> Result<(), Box<dyn std::error::Error>> {
        // Create new trace
        let trace = MemoryTrace {
            id: format!("trace_{}", self.traces.len()),
            vec: embedding,
            valence,
            uses: 1,
            cum_reward: similarity,
            hebbian_weights: [0.0; EMBED_DIM],
            activation_history: vec![similarity],
            hit_count: 0,
            avg_anomaly: 0.0,
        };

        self.traces.push(trace);

        // Manage memory pressure if needed
        self.manage_memory_pressure();

        Ok(())
    }

    /// Retrieve experiential context for anomaly analysis with EQ/IQ regulation
    pub fn retrieve_experiential_context(
        &self, 
        anomaly_embedding: &[f32; EMBED_DIM], 
        context_limit: usize,
        eq_iq_balance: &crate::eq_iq_regulator::EQIQBalance
    ) -> Vec<ExperientialContext> {
        let mut contexts = Vec::new();
        
        // Get similar traces
        let similar_traces = self.retrieve_similar(anomaly_embedding, context_limit * 2);
        
        for (trace, similarity) in similar_traces.iter().take(context_limit) {
            // SECURITY-FIRST: Negative experiences (threats) should have AMPLIFIED relevance
            // "Fear" of threats is appropriate and should inform decisions
            let analytical_relevance = similarity * (1.0 + trace.cum_reward.abs() * 0.1);
            let emotional_relevance = if trace.valence < 0.0 {
                // SECURITY-FIRST: Negative experiences (threats) get AMPLIFIED relevance
                // The system SHOULD "fear" similar patterns to known threats
                trace.valence.abs() * eq_iq_balance.iq * 1.5  // AMPLIFIED threat relevance
            } else {
                trace.valence * eq_iq_balance.eq
            };
            
            // Combined relevance - threat signals are prioritized
            let regulated_relevance = analytical_relevance * eq_iq_balance.iq + 
                                    emotional_relevance * eq_iq_balance.eq;
            
            // SECURITY-FIRST: Negative experiences INCREASE action confidence (block/alert)
            let action_confidence = if trace.valence < 0.0 {
                // Threat patterns boost confidence - we SHOULD act on threat similarities
                regulated_relevance * (1.5 + eq_iq_balance.iq * 0.5)  // AMPLIFIED threat response
            } else {
                regulated_relevance
            };
            
            contexts.push(ExperientialContext {
                memory_id: trace.id.clone(),
                similarity: *similarity,
                valence: trace.valence,
                experience_type: "BDH_SecurityFirst".to_string(),
                relevance_score: action_confidence,
                eq_iq_regulated: true,
                fear_mitigation_applied: false,  // No fear mitigation - threat awareness is good
            });
        }
        
        // Sort by regulated relevance to prioritize actionable experiences
        contexts.sort_by(|a, b| b.relevance_score.partial_cmp(&a.relevance_score).unwrap());
        contexts
    }

    /// Add experiential anomaly trace with EQ/IQ regulation
    pub fn add_experiential_anomaly_trace(
        &mut self, 
        embedding: [f32; EMBED_DIM], 
        anomaly_score: f32,
        is_threat: bool,
        context_stability: f32,
        threat_level: f32
    ) -> String {
        // Create context event for EQ/IQ regulation
        let context = crate::eq_iq_regulator::ContextEvent {
            timestamp: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs_f64(),
            context_stability,
            threat_level,
            response_appropriateness: if is_threat { 0.8 } else { 0.6 },
        };

        // Create feedback event
        let feedback = crate::eq_iq_regulator::FeedbackEvent {
            timestamp: context.timestamp,
            predicted_threat: anomaly_score,
            actual_threat: if is_threat { 1.0 } else { 0.0 },
            accuracy: 1.0 - (anomaly_score - if is_threat { 1.0 } else { 0.0 }).abs(),
        };

        // Calculate EQ/IQ balanced valence
        let eq_iq_balance = self.eq_iq_regulator.calculate_eq_iq_balance(&context, &feedback);
        
        // SECURITY-FIRST: Threats should have STRONG negative valence
        // No "fear mitigation" - the system SHOULD remember and act on threat patterns
        let base_valence = if is_threat { 
            // Strong negative valence for threats - scale with anomaly score
            -anomaly_score * 1.5  // AMPLIFIED threat signal
        } else { 
            anomaly_score * 0.3  // Moderate positive for benign
        };
        
        // Apply EQ/IQ balance, but maintain threat signal strength
        let final_valence = if base_valence < 0.0 {
            // For threats: preserve strong negative valence
            // Higher IQ (accuracy focus) = stronger threat retention
            base_valence * (0.8 + eq_iq_balance.iq * 0.4)  // AMPLIFIED threat memory
        } else {
            base_valence * eq_iq_balance.balance
        };

        // Add the regulated trace
        self.add_trace(embedding, final_valence)
    }

    /// Update experiential trace with outcome feedback and EQ/IQ regulation
    pub fn update_experiential_outcome(
        &mut self,
        trace_id: &str,
        actual_outcome: f32,
        predicted_outcome: f32,
        action_taken: bool,
        was_correct: bool
    ) {
        if let Some(_trace) = self.traces.iter_mut().find(|t| t.id == trace_id) {
            // Calculate outcome-based reward
            let accuracy_reward = 1.0 - (actual_outcome - predicted_outcome).abs();
            let action_reward = if action_taken && was_correct { 0.5 } else if !action_taken && !was_correct { 0.3 } else { -0.2 };
            
            // EQ/IQ regulated reward prevents fear-based learning
            let context = crate::eq_iq_regulator::ContextEvent {
                timestamp: std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_secs_f64(),
                context_stability: 0.7,
                threat_level: actual_outcome,
                response_appropriateness: if was_correct { 0.9 } else { 0.4 },
            };

            let feedback = crate::eq_iq_regulator::FeedbackEvent {
                timestamp: context.timestamp,
                predicted_threat: predicted_outcome,
                actual_threat: actual_outcome,
                accuracy: accuracy_reward,
            };

            let eq_iq_balance = self.eq_iq_regulator.calculate_eq_iq_balance(&context, &feedback);
            
            // SECURITY-FIRST: Failed to act on threat = STRONG negative learning signal
            // No "fear mitigation" - the system MUST learn from missed threats
            let total_reward = (accuracy_reward + action_reward) * eq_iq_balance.balance;
            
            // SECURITY-FIRST: AMPLIFY learning from false negatives (missed threats)
            let final_reward = if total_reward < 0.0 && !action_taken && actual_outcome > 0.5 {
                // Missed a real threat - this is a CRITICAL learning moment
                // AMPLIFY the negative signal to ensure the system learns
                total_reward * (1.5 + eq_iq_balance.iq * 0.5)  // AMPLIFIED false negative penalty
            } else if total_reward > 0.0 && action_taken && actual_outcome < 0.3 {
                // False positive - learn but less aggressively
                total_reward * 0.7  // Reduced false positive impact
            } else {
                total_reward
            };
            
            // Update with EQ/IQ context
            self.reward_update_with_context(
                trace_id,
                final_reward,
                0.1,
                context.context_stability,
                context.threat_level,
                predicted_outcome,
                actual_outcome
            );
        }
    }
    
    // =========================================================================
    // Gap 5: Temporal Sequence Modeling Methods
    // =========================================================================
    
    /// Record a temporal transition from the last trace to the current trace
    pub fn record_temporal_transition(&mut self, trace_id: &str) {
        let timestamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs_f64())
            .unwrap_or(0.0);
        
        // Record transition from last trace to current trace
        if let Some(ref last_id) = self.last_trace_id {
            if last_id != trace_id {
                // Find existing transition or create new one
                let existing_idx = self.trace_transitions.iter()
                    .position(|t| t.from_trace == *last_id && t.to_trace == trace_id);
                
                if let Some(idx) = existing_idx {
                    // Update existing transition weight with decay
                    self.trace_transitions[idx].weight = 
                        self.trace_transitions[idx].weight * self.transition_decay + 0.1;
                    self.trace_transitions[idx].timestamp = timestamp;
                } else {
                    // Create new transition
                    self.trace_transitions.push(TraceTransition {
                        from_trace: last_id.clone(),
                        to_trace: trace_id.to_string(),
                        weight: 0.1,
                        timestamp,
                    });
                }
                
                // Normalize transition weights for this source
                let total_weight: f32 = self.trace_transitions.iter()
                    .filter(|t| t.from_trace == *last_id)
                    .map(|t| t.weight)
                    .sum();
                
                if total_weight > 0.0 {
                    for trans in &mut self.trace_transitions {
                        if trans.from_trace == *last_id {
                            trans.weight /= total_weight;
                        }
                    }
                }
            }
        }
        
        // Update temporal sequence
        self.temporal_sequence.push((trace_id.to_string(), timestamp));
        if self.temporal_sequence.len() > self.max_temporal_sequence {
            self.temporal_sequence.remove(0);
        }
        
        // Update last trace
        self.last_trace_id = Some(trace_id.to_string());
    }
    
    /// Predict the most likely next traces based on learned transitions
    pub fn predict_next_traces(&self, current_trace_id: &str, top_k: usize) -> Vec<(String, f32)> {
        let mut predictions: Vec<(String, f32)> = self.trace_transitions.iter()
            .filter(|t| t.from_trace == current_trace_id)
            .map(|t| (t.to_trace.clone(), t.weight))
            .collect();
        
        predictions.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap());
        predictions.into_iter().take(top_k).collect()
    }
    
    /// Compute temporal context score based on recent trace history
    pub fn compute_temporal_context(&self, query: &[f32; EMBED_DIM]) -> f32 {
        if self.temporal_sequence.is_empty() {
            return 0.0;
        }
        
        let current_time = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs_f64())
            .unwrap_or(0.0);
        
        let mut weighted_valence = 0.0f32;
        let mut weight_sum = 0.0f32;
        
        for (trace_id, timestamp) in self.temporal_sequence.iter().rev() {
            if let Some(trace) = self.traces.iter().find(|t| t.id == *trace_id) {
                // Time-based decay
                let time_diff = current_time - timestamp;
                let time_weight = 0.8f32.powf((time_diff / 60.0) as f32);
                
                // Similarity-based weighting
                let similarity = cosine_sim(&trace.vec, query);
                
                let weight = time_weight * (0.5 + 0.5 * similarity);
                
                weighted_valence += trace.valence * weight;
                weight_sum += weight;
            }
        }
        
        if weight_sum < 1e-8 {
            return 0.0;
        }
        
        (weighted_valence / weight_sum).clamp(-1.0, 1.0)
    }
    
    /// Detect threat escalation patterns in the recent sequence
    pub fn compute_sequence_threat_escalation(&self) -> f32 {
        if self.temporal_sequence.len() < 3 {
            return 0.0;
        }
        
        // Get valences of recent traces
        let mut valences: Vec<f32> = Vec::new();
        for (trace_id, _) in self.temporal_sequence.iter().rev().take(10) {
            if let Some(trace) = self.traces.iter().find(|t| t.id == *trace_id) {
                valences.push(trace.valence);
            }
        }
        
        if valences.len() < 3 {
            return 0.0;
        }
        
        // Compute simple trend (linear regression slope approximation)
        let n = valences.len() as f32;
        let x_sum: f32 = (0..valences.len()).map(|i| i as f32).sum();
        let y_sum: f32 = valences.iter().sum();
        let xy_sum: f32 = valences.iter().enumerate()
            .map(|(i, v)| i as f32 * v)
            .sum();
        let x2_sum: f32 = (0..valences.len()).map(|i| (i as f32).powi(2)).sum();
        
        let slope = (n * xy_sum - x_sum * y_sum) / (n * x2_sum - x_sum.powi(2) + 1e-8);
        
        // Normalize to [-1, 1] range
        (slope * 10.0).clamp(-1.0, 1.0)
    }
    
    /// Get transition statistics
    pub fn get_transition_stats(&self) -> (usize, usize, f32) {
        let source_traces: std::collections::HashSet<_> = self.trace_transitions.iter()
            .map(|t| &t.from_trace)
            .collect();
        
        (
            source_traces.len(),
            self.trace_transitions.len(),
            self.temporal_sequence.len() as f32
        )
    }
}

#[derive(Debug)]
pub struct MemoryStats {
    pub trace_count: usize,
    pub connection_count: usize,
    pub memory_usage: f32,
    pub avg_connection_weight: f32,
    pub avg_self_weight: f32,
    pub learning_rate: f32,
    pub activation_threshold: f32,
    pub performance_trend: f32,
}

fn cosine_sim(a: &[f32; EMBED_DIM], b: &[f32; EMBED_DIM]) -> f32 {
    let dot: f32 = a.iter().zip(b.iter()).map(|(x,y)| x*y).sum();
    let an: f32 = a.iter().map(|x| x*x).sum::<f32>().sqrt();
    let bn: f32 = b.iter().map(|x| x*x).sum::<f32>().sqrt();
    if an==0.0 || bn==0.0 { return 0.0; }
    dot / (an*bn)
}

#[cfg(test)]
mod frequency_drift_tests {
    use super::*;
    use crate::config::Config;

    fn make_features(seed: f32) -> [f32; EMBED_DIM] {
        let mut f = [0.0f32; EMBED_DIM];
        for i in 0..EMBED_DIM {
            f[i] = ((seed + i as f32) * 0.7).sin();
        }
        f
    }

    fn setup_with_trace(seed: f32, valence: f32) -> (BdhMemory, String, [f32; EMBED_DIM]) {
        let mut bdh = BdhMemory::new();
        let features = make_features(seed);
        let id = bdh.add_trace(features, valence);
        (bdh, id, features)
    }

    #[test]
    fn test_hit_count_increments() {
        let (mut bdh, id, _features) = setup_with_trace(1.0, 0.5);
        let initial_uses = bdh.traces.iter().find(|t| t.id == id).unwrap().uses;

        for _ in 0..10 {
            bdh.apply_frequency_drift(&id, 0.1, 5, 0.05, 0.35, 0.1);
        }

        let trace = bdh.traces.iter().find(|t| t.id == id).unwrap();
        assert_eq!(trace.hit_count, 10, "hit_count should be 10 after 10 calls");
        assert_eq!(
            trace.uses, initial_uses,
            "uses should not be incremented by apply_frequency_drift"
        );
    }

    #[test]
    fn test_hit_count_only_matching_trace() {
        let mut bdh = BdhMemory::new();
        let features1 = make_features(1.0);
        let features2 = make_features(99.0);
        let id1 = bdh.add_trace(features1, 0.5);
        let id2 = bdh.add_trace(features2, 0.5);

        for _ in 0..5 {
            bdh.apply_frequency_drift(&id1, 0.1, 5, 0.05, 0.35, 0.1);
        }

        let trace1 = bdh.traces.iter().find(|t| t.id == id1).unwrap();
        let trace2 = bdh.traces.iter().find(|t| t.id == id2).unwrap();
        assert_eq!(trace1.hit_count, 5, "trace1 hit_count should be 5");
        assert_eq!(trace2.hit_count, 0, "trace2 hit_count should remain 0");
    }

    #[test]
    fn test_hit_count_initialized_zero() {
        let mut bdh = BdhMemory::new();

        // add_trace
        let f1 = make_features(1.0);
        let id1 = bdh.add_trace(f1, 0.5);
        let t1 = bdh.traces.iter().find(|t| t.id == id1).unwrap();
        assert_eq!(t1.hit_count, 0, "add_trace should init hit_count to 0");
        assert_eq!(t1.avg_anomaly, 0.0, "add_trace should init avg_anomaly to 0.0");

        // add_mesh_trace
        let f2 = make_features(2.0);
        let id2 = bdh.add_mesh_trace(f2, 0.3);
        let t2 = bdh.traces.iter().find(|t| t.id == id2).unwrap();
        assert_eq!(t2.hit_count, 0, "add_mesh_trace should init hit_count to 0");
        assert_eq!(t2.avg_anomaly, 0.0, "add_mesh_trace should init avg_anomaly to 0.0");

        // store_trace
        let f3 = make_features(3.0);
        bdh.store_trace(f3, 0.5, 0.4).unwrap();
        let t3 = bdh.traces.last().unwrap();
        assert_eq!(t3.hit_count, 0, "store_trace should init hit_count to 0");
        assert_eq!(t3.avg_anomaly, 0.0, "store_trace should init avg_anomaly to 0.0");
    }

    #[test]
    fn test_drift_activates_at_threshold() {
        let (mut bdh, id, _features) = setup_with_trace(1.0, 0.5);
        let initial_valence = bdh.traces.iter().find(|t| t.id == id).unwrap().valence;

        // First 4 calls: below freq_min_hits=5, should return 0.0
        for i in 0..4 {
            let drift = bdh.apply_frequency_drift(&id, 0.1, 5, 0.05, 0.35, 0.1);
            assert_eq!(
                drift, 0.0,
                "call {} should return 0.0 (below threshold)",
                i + 1
            );
        }

        // 5th call: at threshold, should return > 0.0
        let drift = bdh.apply_frequency_drift(&id, 0.1, 5, 0.05, 0.35, 0.1);
        assert!(
            drift > 0.0,
            "5th call should return positive drift, got {}",
            drift
        );

        let final_valence = bdh.traces.iter().find(|t| t.id == id).unwrap().valence;
        assert!(
            final_valence < initial_valence,
            "valence should decrease after drift activates: initial={} final={}",
            initial_valence,
            final_valence
        );
    }

    #[test]
    fn test_no_drift_below_threshold() {
        let (mut bdh, id, _features) = setup_with_trace(1.0, 0.5);
        let initial_valence = bdh.traces.iter().find(|t| t.id == id).unwrap().valence;

        for _ in 0..3 {
            bdh.apply_frequency_drift(&id, 0.1, 5, 0.05, 0.35, 0.1);
        }

        let final_valence = bdh.traces.iter().find(|t| t.id == id).unwrap().valence;
        assert!(
            (final_valence - initial_valence).abs() < f32::EPSILON,
            "valence should be unchanged below threshold: initial={} final={}",
            initial_valence,
            final_valence
        );
    }

    #[test]
    fn test_drift_direction_toward_benign() {
        let (mut bdh, id, _features) = setup_with_trace(1.0, 0.5);
        let initial_valence = bdh.traces.iter().find(|t| t.id == id).unwrap().valence;

        for _ in 0..20 {
            let drift = bdh.apply_frequency_drift(&id, 0.1, 5, 0.05, 0.35, 0.1);
            assert!(
                drift >= 0.0,
                "drift should never be negative (it is subtracted from valence), got {}",
                drift
            );
        }

        let final_valence = bdh.traces.iter().find(|t| t.id == id).unwrap().valence;
        assert!(
            final_valence < initial_valence,
            "final valence should be less than initial: initial={} final={}",
            initial_valence,
            final_valence
        );
    }

    #[test]
    fn test_high_anomaly_blocks_drift() {
        let (mut bdh, id, _features) = setup_with_trace(1.0, 0.5);
        let initial_valence = bdh.traces.iter().find(|t| t.id == id).unwrap().valence;

        for _ in 0..10 {
            let drift = bdh.apply_frequency_drift(&id, 0.9, 5, 0.05, 0.35, 0.1);
            assert_eq!(drift, 0.0, "high anomaly should block drift");
        }

        let trace = bdh.traces.iter().find(|t| t.id == id).unwrap();
        assert_eq!(trace.hit_count, 10, "hit_count should still increment");
        assert!(
            (trace.valence - initial_valence).abs() < f32::EPSILON,
            "valence should be unchanged when anomaly blocks drift: initial={} final={}",
            initial_valence,
            trace.valence
        );
    }

    #[test]
    fn test_high_valence_threat_immune() {
        let (mut bdh, id, _features) = setup_with_trace(1.0, 0.9);

        for _ in 0..100 {
            let drift = bdh.apply_frequency_drift(&id, 0.1, 5, 0.05, 0.35, 0.1);
            assert_eq!(
                drift, 0.0,
                "high-confidence threat (valence 0.9) should be immune to drift"
            );
        }

        let final_valence = bdh.traces.iter().find(|t| t.id == id).unwrap().valence;
        assert!(
            (final_valence - 0.9).abs() < f32::EPSILON,
            "valence should remain 0.9, got {}",
            final_valence
        );
    }

    #[test]
    fn test_logarithmic_saturation() {
        // First trace: apply drift 10 times
        let (mut bdh1, id1, _) = setup_with_trace(1.0, 0.6);
        let mut total_drift_10 = 0.0f32;
        for _ in 0..10 {
            total_drift_10 += bdh1.apply_frequency_drift(&id1, 0.1, 5, 0.05, 0.35, 0.1);
        }

        // Second trace: apply drift 100 times
        let (mut bdh2, id2, _) = setup_with_trace(1.0, 0.6);
        let mut total_drift_100 = 0.0f32;
        for _ in 0..100 {
            total_drift_100 += bdh2.apply_frequency_drift(&id2, 0.1, 5, 0.05, 0.35, 0.1);
        }

        // The 100-call drift should NOT be 10x the 10-call drift (logarithmic saturation)
        let ratio = if total_drift_10 > 0.0 {
            total_drift_100 / total_drift_10
        } else {
            // If 10-call drift is 0 (all below threshold), this test still passes
            // since 100-call drift should be small too
            1.0
        };

        assert!(
            ratio < 10.0,
            "drift should saturate logarithmically: 10-call={} 100-call={} ratio={}",
            total_drift_10,
            total_drift_100,
            ratio
        );
    }

    #[test]
    fn test_drift_does_not_undershoot() {
        let (mut bdh, id, _features) = setup_with_trace(1.0, 0.3);

        for _ in 0..1000 {
            bdh.apply_frequency_drift(&id, 0.1, 5, 0.05, 0.35, 0.1);
        }

        let final_valence = bdh.traces.iter().find(|t| t.id == id).unwrap().valence;
        assert!(
            final_valence >= -1.0,
            "valence should never go below -1.0, got {}",
            final_valence
        );
    }

    #[test]
    fn test_empty_memory_no_panic() {
        let mut bdh = BdhMemory::new();
        let drift = bdh.apply_frequency_drift("nonexistent_id", 0.1, 5, 0.05, 0.35, 0.1);
        assert_eq!(
            drift, 0.0,
            "should return 0.0 for nonexistent trace without panicking"
        );
    }

    #[test]
    fn test_no_match_no_increment() {
        let (mut bdh, id, _features) = setup_with_trace(1.0, 0.5);

        // Call with a completely wrong trace_id
        bdh.apply_frequency_drift("wrong_id_that_does_not_exist", 0.1, 5, 0.05, 0.35, 0.1);

        let trace = bdh.traces.iter().find(|t| t.id == id).unwrap();
        assert_eq!(
            trace.hit_count, 0,
            "original trace hit_count should stay 0 when a different id is used"
        );
    }

    #[test]
    fn test_config_defaults() {
        let config = Config::load_default();
        assert_eq!(config.freq_drift_enabled, true, "freq_drift_enabled default");
        assert_eq!(config.freq_min_hits, 5, "freq_min_hits default");
        assert!(
            (config.freq_max_drift - 0.05).abs() < f32::EPSILON,
            "freq_max_drift default should be 0.05, got {}",
            config.freq_max_drift
        );
        assert!(
            (config.freq_anomaly_gate - 0.35).abs() < f32::EPSILON,
            "freq_anomaly_gate default should be 0.35, got {}",
            config.freq_anomaly_gate
        );
        assert!(
            (config.freq_anomaly_alpha - 0.1).abs() < f32::EPSILON,
            "freq_anomaly_alpha default should be 0.1, got {}",
            config.freq_anomaly_alpha
        );
    }
}
