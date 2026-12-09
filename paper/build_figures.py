"""Render the paper's two figures as vector PDFs and PNG previews."""
import json
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch

PAPER = Path(__file__).resolve().parent
INK, BLUE, TEAL, MUTED = "#1b293b", "#2f5593", "#08756f", "#465a70"
plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 10, "pdf.fonttype": 42, "text.color": INK})


def save(fig, name):
    fig.savefig(PAPER / f"{name}.pdf", facecolor="white")
    fig.savefig(PAPER / f"{name}.png", dpi=230, facecolor="white")
    plt.close(fig)


def architecture():
    fig, ax = plt.subplots(figsize=(8.0, 3.25))
    fig.subplots_adjust(left=0.025, right=0.975, top=0.95, bottom=0.07)
    ax.set(xlim=(0, 100), ylim=(0, 40))
    ax.axis("off")

    def box(x, y, width, title, body, color=BLUE):
        ax.add_patch(FancyBboxPatch((x, y), width, 12, boxstyle="round,pad=0.3,rounding_size=1.2",
                                    facecolor="#f3f7fa", edgecolor=color, linewidth=1.2))
        ax.text(x + width / 2, y + 8.8, title, ha="center", va="center", weight="bold", color=color)
        ax.text(x + width / 2, y + 4.1, body, ha="center", va="center", fontsize=8.4, linespacing=1.35)

    def arrow(x1, y1, x2, y2):
        ax.annotate("", (x2, y2), (x1, y1), arrowprops={"arrowstyle": "-|>", "color": MUTED, "lw": 1.25})

    box(1, 25, 24, "Observed telemetry", "IPS and flows\nNAT, RADIUS and devices")
    box(38, 25, 24, "Entity attribution", "Ports and lease intervals\nAccount or single asset")
    box(75, 25, 24, "ATT&CK candidates", "Signature exemplars\nFlow context and abstention")
    box(12, 5, 29, "Evidence review", "Claim coverage and\nindependent output review", TEAL)
    box(59, 5, 29, "Correlation and ranking", "Entity isolation, time order\nand analyst triage", TEAL)
    arrow(25.6, 31, 37.4, 31)
    ax.plot((13, 13, 87), (37.4, 39.3, 39.3), color=MUTED, lw=1.25)
    arrow(87, 39.3, 87, 37.5)
    arrow(54, 24.5, 64, 17.6)
    arrow(87, 24.5, 82, 17.6)
    arrow(58.4, 11, 41.6, 11)
    save(fig, "architecture")


def replay_counts(metrics):
    fig, ax = plt.subplots(figsize=(7.4, 2.85))
    fig.subplots_adjust(left=0.37, right=0.96, top=0.93, bottom=0.25)
    values = (964, 67, metrics["chains"])
    labels = ("Earlier project report*", "Replayed rule baseline", "Context-checked mapper")
    y = (2, 1, 0)
    ax.set(xscale="log", xlim=(1, 1700), ylim=(-0.55, 2.55))
    ax.set_yticks(y, labels)
    ax.set_xticks((1, 10, 100, 1000), ("1", "10", "100", "1,000"))
    ax.set_xlabel("Chain candidates (log scale)")
    ax.set_axisbelow(True)
    ax.grid(axis="x", which="major", color="#dbe2ea")
    ax.tick_params(axis="both", which="both", length=0, pad=7, colors=INK)
    ax.spines[:].set_visible(False)
    for row, value, color in zip(y, values, (MUTED, BLUE, TEAL), strict=True):
        ax.hlines(row, 1, value, color=color, lw=1.8, linestyle="--" if row == 2 else "-")
        ax.scatter(value, row, s=49, edgecolor=color, facecolor="white" if row == 2 else color, zorder=3)
        ax.annotate(str(value), (value, row), xytext=(9, 0), textcoords="offset points", va="center", weight="bold")
    fig.text(0.37, 0.023, "* Historical count. Earlier replay inputs were unavailable.", fontsize=8, color=MUTED)
    save(fig, "replay_counts")


if __name__ == "__main__":
    architecture()
    replay_counts(json.loads((PAPER / "semantic_replay.json").read_text(encoding="utf-8-sig")))
