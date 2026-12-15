import re
from urllib.parse import urlparse
import torch
import torch.nn as nn
import gradio as gr


class Module(nn.Module):
    def __init__(self, in_layer, h1, h2, out_layer):
        super().__init__()
        self.Fc1 = nn.Linear(in_layer, h1)
        self.Fc2 = nn.Linear(h1, h2)
        self.out = nn.Linear(h2, out_layer)
        self.relu = nn.ReLU()

    def forward(self, x):
        x = self.relu(self.Fc1(x))
        x = self.relu(self.Fc2(x))
        return self.out(x)


device = torch.device('cuda' if torch.cuda.is_available() else 'cpu')
model = Module(in_layer=10, h1=20, h2=10, out_layer=2).to(device)
model.load_state_dict(torch.load("phishing_model.pth", map_location=device))
model.eval()


def extract_url_features(url):
    if not url.startswith(("http://", "https://")):
        url = "http://" + url
    parsed = urlparse(url)
    domain = parsed.netloc

    ip_addr = -1 if re.match(r"^\d+\.\d+\.\d+\.\d+", domain) else 1
    length = 1 if len(url) < 54 else (0 if len(url) <= 75 else -1)
    shortener = -1 if any(s in url for s in ["bit.ly", "tinyurl", "goo.gl", "t.co", "ow.ly"]) else 1
    at_symbol = -1 if "@" in url else 1
    double_slash = -1 if url.rfind("//") > 7 else 1
    prefix_suffix = -1 if "-" in domain else 1
    dots = domain.replace("www.", "").count(".")
    sub_domain = 1 if dots == 1 else (0 if dots == 2 else -1)
    https_ssl = 1 if parsed.scheme == "https" else -1
    https_in_domain = -1 if "https" in domain else 1
    port = -1 if ":" in domain else 1

    features = [ip_addr, length, shortener, at_symbol, double_slash,
                prefix_suffix, sub_domain, https_ssl, https_in_domain, port]
    return torch.tensor([features], dtype=torch.float32, device=device)


# 3. Connect model to Gradio UI
def check_url(url):
    if not url.strip():
        return "Please paste a URL first."

    features = extract_url_features(url.strip())
    with torch.no_grad():
        probs = torch.softmax(model(features), dim=1)[0]
        safety_score = probs[1].item() * 100

    if safety_score >= 50:
        return f" SAFE LINK — Safety Score: {safety_score:.1f}%"
    else:
        return f" PHISHING WARNING — Safety Score: {safety_score:.1f}%"


cyber_css = """
@import url('https://fonts.googleapis.com/css2?family=Orbitron:wght@600;800&family=JetBrains+Mono:wght@400;600&display=swap');

body, .gradio-container {
    background: radial-gradient(circle at top right, #1e0936 0%, #090412 55%, #05020a 100%) !important;
    color: #e9d5ff !important;
    font-family: 'JetBrains Mono', monospace !important;
}

.gradio-container {
    max-width: 960px !important;
    margin: auto !important;
    padding-top: 24px !important;
}

.cyber-header {
    background: linear-gradient(135deg, rgba(88, 28, 135, 0.35), rgba(15, 7, 30, 0.9));
    border: 1px solid #a855f7;
    box-shadow: 0 0 22px rgba(168, 85, 247, 0.35), inset 0 0 18px rgba(236, 72, 153, 0.15);
    border-radius: 12px;
    padding: 20px 24px;
    margin-bottom: 16px;
}

.cyber-title {
    font-family: 'Orbitron', sans-serif !important;
    font-size: 1.65rem;
    letter-spacing: 2px;
    margin: 0 0 6px 0;
    background: linear-gradient(90deg, #e879f9, #a855f7, #38bdf8);
    -webkit-background-clip: text;
    -webkit-text-fill-color: transparent;
    text-transform: uppercase;
}

.cyber-sub {
    margin: 0;
    color: #c084fc;
    font-size: 0.88rem;
}

.panel-box {
    background: rgba(15, 7, 30, 0.78) !important;
    border: 1px solid rgba(168, 85, 247, 0.45) !important;
    box-shadow: 0 0 16px rgba(139, 92, 246, 0.18) !important;
    border-radius: 12px !important;
    padding: 16px !important;
}

textarea, input {
    background: #0d061c !important;
    border: 1px solid #7e22ce !important;
    color: #f3e8ff !important;
    font-family: 'JetBrains Mono', monospace !important;
}

textarea:focus, input:focus {
    border-color: #e879f9 !important;
    box-shadow: 0 0 12px rgba(232, 121, 249, 0.45) !important;
}

button.primary {
    background: linear-gradient(90deg, #9333ea, #db2777) !important;
    border: 1px solid #f0abfc !important;
    color: #ffffff !important;
    font-family: 'Orbitron', sans-serif !important;
    letter-spacing: 1.2px !important;
    box-shadow: 0 0 16px rgba(219, 39, 119, 0.5) !important;
    transition: all 0.2s ease !important;
}

button.primary:hover {
    box-shadow: 0 0 26px rgba(232, 121, 249, 0.85) !important;
    transform: translateY(-1px);
}

button.secondary {
    background: rgba(88, 28, 135, 0.25) !important;
    border: 1px solid #7e22ce !important;
    color: #d8b4fe !important;
}

.result-card {
    padding: 18px;
    border-radius: 10px;
    background: #0b0417;
    border: 1px solid #9333ea;
    min-height: 155px;
    display: flex;
    flex-direction: column;
    justify-content: center;
}

.status-safe {
    border-color: #22d3ee;
    box-shadow: 0 0 18px rgba(34, 211, 238, 0.25);
}

.status-danger {
    border-color: #f43f5e;
    box-shadow: 0 0 20px rgba(244, 63, 94, 0.35);
}
"""

def analyze_url_cyber(url: str):
    if not url or not url.strip():
        return """
        <div class="result-card">
            <div style="color:#a855f7; font-size:0.8rem;">[ SYSTEM IDLE ]</div>
            <div style="color:#e9d5ff; margin-top:6px;">Awaiting target URL for neural threat scan...</div>
        </div>
        """

    raw_result = check_url(url.strip())
    is_safe = "SAFE LINK" in raw_result.upper()
    card_class = "result-card status-safe" if is_safe else "result-card status-danger"
    accent = "#22d3ee" if is_safe else "#fb7185"
    tag = "VERIFIED // LOW THREAT" if is_safe else "ALERT // PHISHING SIGNATURE DETECTED"

    return f"""
    <div class="{card_class}">
        <div style="color:{accent}; font-size:0.78rem; letter-spacing:1.5px; margin-bottom:8px;">
            ● {tag}
        </div>
        <div style="font-family:'Orbitron', sans-serif; font-size:1.15rem; color:#ffffff; margin-bottom:10px;">
            {raw_result}
        </div>
        <div style="color:#a78bfa; font-size:0.78rem; word-break:break-all;">
            TARGET: {url.strip()}
        </div>
    </div>
    """

cyber_theme = gr.themes.Base(
    primary_hue="purple",
    secondary_hue="pink",
    neutral_hue="slate",
)

with gr.Blocks(theme=cyber_theme, css=cyber_css) as demo:
    gr.HTML(
        """
        <div class="cyber-header">
            <div style="color:#e879f9; font-size:0.75rem; letter-spacing:2px; margin-bottom:4px;">
                NEURAL DEFENSE MATRIX // v2.0
            </div>
            <h1 class="cyber-title">AI Phishing Link Detector</h1>
            <p class="cyber-sub">Deep-packet URL heuristic &amp; PyTorch threat classification terminal</p>
        </div>
        """
    )

    with gr.Row():
        with gr.Column(scale=3, elem_classes="panel-box"):
            url_input = gr.Textbox(
                label="TARGET URL STREAM",
                placeholder="https://suspicious-domain.xyz/login",
                lines=1,
            )
            with gr.Row():
                scan_btn = gr.Button("EXECUTE SCAN", variant="primary")
                clear_btn = gr.ClearButton([url_input], value="PURGE", variant="secondary")

            gr.Examples(
                examples=[
                    ["https://www.google.com"],
                    ["http://secure-login-verify-account-update.xyz/auth"],
                ],
                inputs=url_input,
                label="PRESET TEST VECTORS",
            )

        with gr.Column(scale=2, elem_classes="panel-box"):
            result_display = gr.HTML(
                value="""
                <div class="result-card">
                    <div style="color:#a855f7; font-size:0.8rem;">[ SYSTEM READY ]</div>
                    <div style="color:#c084fc; margin-top:6px;">Input a URL and press EXECUTE SCAN.</div>
                </div>
                """
            )

    scan_btn.click(fn=analyze_url_cyber, inputs=url_input, outputs=result_display)
    url_input.submit(fn=analyze_url_cyber, inputs=url_input, outputs=result_display)

demo.launch()