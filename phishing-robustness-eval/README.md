# Phishing email detectors under distribution shift and attack

Robustness and evaluation study of two phishing-email detectors (fine-tuned DistilBERT and TF-IDF + LightGBM), with a zero-shot Qwen2.5-3B-Instruct baseline.
Course paper, United International University (UIU), CSE 4531 Computer Security.

## What is here

| Folder | Content |
|---|---|
| `paper/` | LaTeX source (`main.tex`, `references.bib`), figures, compiled `paper.pdf` |
| `notebooks/` | `Phishing_Robustness_Complete.ipynb`, the Colab notebook that produced every result |
| `results/` | All result tables as CSV (metrics, external transfer, PPV, good-word, LLM rewrite, McNemar) |
| `scripts/` | `make_figures.py` rebuilds the four paper figures from `results/` |

## Main findings

- The benchmark label is confounded with source and year; 91.1% of positive test emails are spam; 17.3% of test emails are near-duplicates of training emails.
- Phishing recall transfers to external corpora (95 to 99%), but false-positive rates do not.
- At 1% phishing prevalence, PPV drops from about 50% to 3 to 16% on external data.
- Good-word padding and informal or conversational LLM rewrites evade the detectors; formal and paraphrase rewrites almost never do.

## Reproduce

1. Open the notebook in Google Colab (T4 GPU) and set the Drive paths in the config cell.
2. Datasets (download yourself, not included): CEAS-08, SpamAssassin and Nazario in the curated release by Champa et al.; Enron and Nigerian Fraud from Zenodo record 8339691 (doi 10.5281/zenodo.8339691); Ling-Spam; PhishFuzzer (github.com/DataPhish/PhishFuzzer).
3. Run the cells in order. Outputs go to `results_final/`.
4. Figures: `pip install -r requirements.txt`, then from the repo root `python scripts/make_figures.py`.
5. Paper: upload `paper/` to Overleaf (pdfLaTeX) or run `pdflatex` and `bibtex`.

Random seed 42 throughout; good-word attacks use 5 seeds.

## Ethics and safety

The datasets contain real phishing and spam. This repository contains no raw emails and no LLM-rewritten phishing text, only aggregate numbers. Rewrites were generated only as semantic-preserving edits of existing dataset emails for the robustness test. Do not open links from the datasets or send them to a live mail system.

## Citation

Nadia Akter Labonno. *Phishing email detectors under distribution shift and attack: a robustness and evaluation study.* 2027.
