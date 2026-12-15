# Phishing URL Detector

A machine learning cybersecurity application that analyzes URLs in real time to distinguish legitimate websites from potential phishing links. Powered by a custom **PyTorch** neural network (`nn.Module`) and wrapped in a custom-themed **Gradio** web interface, the tool extracts structural URL features and returns an immediate threat assessment.

---

## Overview

Phishing attacks frequently rely on deceptive domain structures, unusual characters, IP-based hosts, or misleading subdomains to imitate trusted services. Instead of relying solely on static blocklists, this project evaluates the structural characteristics of any submitted URL and runs inference through a trained PyTorch classifier to flag suspicious signatures on the spot.

## Key Features

- **Structural URL Feature Extraction (`extract_url_features`):** Parses submitted links to extract lexical and structural signals indicative of phishing behavior.
- **PyTorch Neural Network Inference (`nn.Module`):** Evaluates extracted feature vectors using a custom PyTorch model with automatic device selection (CPU or CUDA GPU).
- **Cyber-Themed Gradio Dashboard (`analyze_url_cyber`):** Displays clean, color-coded threat cards (`VERIFIED // LOW THREAT` vs. `ALERT // PHISHING SIGNATURE DETECTED`) alongside the inspected target URL.
- **Local & Shareable Execution:** Runs locally in any browser via Gradio, with optional temporary public tunneling (`share=True`) for live demonstrations.

## Tech Stack

- **Language:** Python 3.x
- **Deep Learning:** PyTorch (`torch.nn`)
- **Web Interface:** Gradio (custom `gr.themes.Base` theme & CSS)




