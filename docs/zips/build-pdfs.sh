#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
HEADER_TEX="$(mktemp --suffix=.tex)"
trap 'rm -f "$HEADER_TEX"' EXIT

cat <<'EOF' > "$HEADER_TEX"
\usepackage{tocloft}
\setlength{\cftbeforesecskip}{1.5pt}
\setlength{\cftbeforesubsecskip}{0.5pt}
EOF

build_zip_pdf() {
    local md_file="$1"
    local pdf_file="$2"
    local title="$3"
    local date_str="$4"

    # Keep the .md source in pure ZIP 0 Pandoc-Markdown format (indented metadata block at top),
    # while rendering a proper LaTeX cover title + single-page TOC for the PDF edition.
    {
        printf '\\clearpage\n\n'
        tail -n +9 "$md_file"
    } | pandoc -f markdown -o "$pdf_file" \
        --pdf-engine=pdflatex \
        --toc --toc-depth=2 \
        -H "$HEADER_TEX" \
        -M title="$title" \
        -M subtitle="ZIP: Unassigned | Status: Draft | Category: Standards / Wallet / Ecosystem | License: MIT" \
        -M author="Ryan Quinn Ford <ryan@zcashlabs.com>" \
        -M date="$date_str" \
        -V geometry:margin=0.9in \
        -V colorlinks=true -V linkcolor=blue -V urlcolor=blue -V fontsize=10pt
}

build_zip_pdf \
    "$SCRIPT_DIR/draft-ford-ironwood-hybrid-mlkem1024.md" \
    "$SCRIPT_DIR/draft-ford-ironwood-hybrid-mlkem1024.pdf" \
    "Draft ZIP: Hybrid ML-KEM-1024 Note Encryption for Ironwood" \
    "2026-12-23"

build_zip_pdf \
    "$SCRIPT_DIR/draft-ford-ironwood-mlkem-pki-pir.md" \
    "$SCRIPT_DIR/draft-ford-ironwood-mlkem-pki-pir.pdf" \
    "Draft ZIP: On-Chain ML-KEM-1024 Key Registry and PIR Lookup for Ironwood" \
    "2026-12-23"

build_zip_pdf \
    "$SCRIPT_DIR/draft-ford-ironwood-mlkem-payment-discovery-pir.md" \
    "$SCRIPT_DIR/draft-ford-ironwood-mlkem-payment-discovery-pir.pdf" \
    "Draft ZIP: Private Payment Discovery PIR, Bucket-Row Segments, and Seed Recovery for Ironwood" \
    "2026-12-23"

build_zip_pdf \
    "$SCRIPT_DIR/draft-ford-pq-onboarding.md" \
    "$SCRIPT_DIR/draft-ford-pq-onboarding.pdf" \
    "Draft ZIP: Zero-Balance Post-Quantum Onboarding and Self-Funded Key Registration" \
    "2026-12-23"

echo "Built all 4 ZIP PDFs in $SCRIPT_DIR"
