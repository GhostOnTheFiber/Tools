#!/usr/bin/env python3
"""Generate graphs from frequency drift evaluation CSV."""

import csv
from pathlib import Path

# Try matplotlib; if missing, print install hint and exit
try:
    import matplotlib.pyplot as plt
    import matplotlib.ticker as mticker
except ImportError:
    print("matplotlib not found. Install it with:")
    print("  pip install matplotlib")
    print("  # or: nix-shell -p python3Packages.matplotlib --run 'python3 tests/results/plot_frequency_drift.py'")
    raise SystemExit(1)

CSV_PATH = Path(__file__).parent / "frequency_drift_comparison.csv"
OUT_DIR = Path(__file__).parent / "visualizations"
OUT_DIR.mkdir(parents=True, exist_ok=True)

# ── Parse CSV ──
data = {}  # metric -> [(reps, without, with, delta)]
with open(CSV_PATH) as f:
    reader = csv.DictReader(f)
    for row in reader:
        metric = row["metric"]
        reps = int(row["benign_reps"])
        without = float(row["without_drift"])
        with_ = float(row["with_drift"])
        delta = float(row["delta"])
        data.setdefault(metric, []).append((reps, without, with_, delta))

# Sort each metric by reps
for k in data:
    data[k].sort(key=lambda x: x[0])

volumes = [d[0] for d in data["f1_score"]]
vol_labels = [f"{v}x" for v in volumes]

# ── Style ──
plt.rcParams.update({
    "figure.facecolor": "#1a1a2e",
    "axes.facecolor": "#16213e",
    "axes.edgecolor": "#e0e0e0",
    "axes.labelcolor": "#e0e0e0",
    "text.color": "#e0e0e0",
    "xtick.color": "#e0e0e0",
    "ytick.color": "#e0e0e0",
    "grid.color": "#2a2a4a",
    "grid.alpha": 0.5,
    "font.size": 11,
    "axes.titlesize": 14,
    "figure.titlesize": 16,
})

C_WITHOUT = "#ff6b6b"
C_WITH = "#4ecdc4"
C_DELTA = "#ffd93d"

# ════════════════════════════════════════════════════════════════
# Figure 1: Classification Metrics (2x2 grid)
# ════════════════════════════════════════════════════════════════
fig, axes = plt.subplots(2, 2, figsize=(12, 9))
fig.suptitle("Frequency Drift: Classification Metrics by Traffic Volume", fontweight="bold")

metrics_grid = [
    ("f1_score", "F1 Score"),
    ("accuracy", "Accuracy"),
    ("false_positive_rate", "False Positive Rate"),
    ("false_negative_rate", "False Negative Rate"),
]

for ax, (metric, title) in zip(axes.flat, metrics_grid):
    rows = data[metric]
    without_vals = [r[1] for r in rows]
    with_vals = [r[2] for r in rows]

    x = range(len(volumes))
    width = 0.35
    bars1 = ax.bar([i - width/2 for i in x], without_vals, width, label="Without Drift", color=C_WITHOUT, alpha=0.85)
    bars2 = ax.bar([i + width/2 for i in x], with_vals, width, label="With Drift", color=C_WITH, alpha=0.85)

    ax.set_title(title, fontweight="bold")
    ax.set_xticks(list(x))
    ax.set_xticklabels(vol_labels)
    ax.set_xlabel("Benign Repetitions")
    ax.legend(fontsize=9)
    ax.grid(axis="y")

    # Annotate values
    for bar in bars1:
        h = bar.get_height()
        ax.text(bar.get_x() + bar.get_width()/2, h + 0.005, f"{h:.3f}", ha="center", va="bottom", fontsize=8)
    for bar in bars2:
        h = bar.get_height()
        ax.text(bar.get_x() + bar.get_width()/2, h + 0.005, f"{h:.3f}", ha="center", va="bottom", fontsize=8)

plt.tight_layout()
fig.savefig(OUT_DIR / "classification_metrics.png", dpi=200, bbox_inches="tight")
plt.close(fig)
print(f"  Saved {OUT_DIR / 'classification_metrics.png'}")

# ════════════════════════════════════════════════════════════════
# Figure 2: Trace Quality — the key drift impact chart
# ════════════════════════════════════════════════════════════════
fig, axes = plt.subplots(1, 3, figsize=(15, 5))
fig.suptitle("Frequency Drift: Trace Quality Impact", fontweight="bold")

# Panel 1: Benign valence shift
ax = axes[0]
rows = data["avg_benign_valence"]
without_vals = [r[1] for r in rows]
with_vals = [r[2] for r in rows]
x = range(len(volumes))
width = 0.35
ax.bar([i - width/2 for i in x], without_vals, width, label="Without Drift", color=C_WITHOUT, alpha=0.85)
ax.bar([i + width/2 for i in x], with_vals, width, label="With Drift", color=C_WITH, alpha=0.85)
ax.set_title("Avg Benign Trace Valence", fontweight="bold")
ax.set_xticks(list(x))
ax.set_xticklabels(vol_labels)
ax.set_xlabel("Benign Repetitions")
ax.set_ylabel("Valence (lower = more benign)")
ax.legend(fontsize=9)
ax.grid(axis="y")
ax.axhline(y=0, color="#ffffff", linewidth=0.5, linestyle="--", alpha=0.3)

# Panel 2: Valence delta (the drift effect)
ax = axes[1]
deltas = [r[3] for r in rows]
colors = [C_WITH if d < 0 else C_WITHOUT for d in deltas]
bars = ax.bar(vol_labels, deltas, color=colors, alpha=0.85)
ax.set_title("Valence Delta (with - without)", fontweight="bold")
ax.set_xlabel("Benign Repetitions")
ax.set_ylabel("Valence Change")
ax.axhline(y=0, color="#ffffff", linewidth=0.5, linestyle="--", alpha=0.3)
ax.grid(axis="y")
for bar, d in zip(bars, deltas):
    h = bar.get_height()
    ax.text(bar.get_x() + bar.get_width()/2, h - 0.003, f"{d:.4f}", ha="center", va="top", fontsize=9, fontweight="bold")

# Panel 3: Hit count growth
ax = axes[2]
rows_hc = data["avg_benign_hit_count"]
hit_counts = [r[2] for r in rows_hc]  # with_drift values
ax.bar(vol_labels, hit_counts, color=C_WITH, alpha=0.85)
ax.set_title("Avg Benign Hit Count (with drift)", fontweight="bold")
ax.set_xlabel("Benign Repetitions")
ax.set_ylabel("Hit Count")
ax.grid(axis="y")
for i, (v, hc) in enumerate(zip(vol_labels, hit_counts)):
    ax.text(i, hc + 10, f"{hc:.0f}", ha="center", va="bottom", fontsize=9, fontweight="bold")

plt.tight_layout()
fig.savefig(OUT_DIR / "trace_quality.png", dpi=200, bbox_inches="tight")
plt.close(fig)
print(f"  Saved {OUT_DIR / 'trace_quality.png'}")

# ════════════════════════════════════════════════════════════════
# Figure 3: Summary dashboard — single chart
# ════════════════════════════════════════════════════════════════
fig, ax = plt.subplots(figsize=(10, 6))
fig.suptitle("Frequency Drift: Benign Valence Convergence", fontweight="bold", y=0.98)

rows_bv = data["avg_benign_valence"]
rows_tv = data["avg_threat_valence"]

ax.plot(volumes, [r[1] for r in rows_bv], "o--", color=C_WITHOUT, label="Benign valence (no drift)", linewidth=2, markersize=8)
ax.plot(volumes, [r[2] for r in rows_bv], "o-", color=C_WITH, label="Benign valence (with drift)", linewidth=2, markersize=8)
ax.plot(volumes, [r[1] for r in rows_tv], "s--", color="#ff9999", label="Threat valence (no drift)", linewidth=2, markersize=8)
ax.plot(volumes, [r[2] for r in rows_tv], "s-", color="#99ffcc", label="Threat valence (with drift)", linewidth=2, markersize=8)

ax.axhline(y=0.5, color=C_DELTA, linewidth=1.5, linestyle=":", alpha=0.7, label="Threat threshold (0.5)")
ax.axhline(y=0.0, color="#ffffff", linewidth=0.5, linestyle="--", alpha=0.2)

ax.set_xlabel("Benign Traffic Repetitions")
ax.set_ylabel("Average Trace Valence")
ax.set_xscale("log")
ax.xaxis.set_major_formatter(mticker.ScalarFormatter())
ax.set_xticks(volumes)
ax.set_xticklabels(vol_labels)
ax.legend(loc="center right", fontsize=9)
ax.grid(True)

# Annotate the gap
for r in rows_bv:
    reps, wo, wi, _ = r
    gap = wo - wi
    mid = (wo + wi) / 2
    ax.annotate(
        f"gap: {gap:.4f}",
        xy=(reps, mid), fontsize=8, ha="left",
        xytext=(15, 0), textcoords="offset points",
        color=C_DELTA, fontweight="bold",
    )

plt.tight_layout()
fig.savefig(OUT_DIR / "valence_convergence.png", dpi=200, bbox_inches="tight")
plt.close(fig)
print(f"  Saved {OUT_DIR / 'valence_convergence.png'}")

print("\nDone. All charts saved to tests/results/visualizations/")
