"""zeroday-ai demo: launches the web app (Streamlit) in the browser."""
import argparse
import sys
from pathlib import Path

# Light, plain theme: a single accent color (#0F172A), 1 px rules
THEME = ["--theme.base", "light", "--theme.primaryColor", "#0F172A", "--theme.backgroundColor", "#FAFAFA",
         "--theme.secondaryBackgroundColor", "#F4F4F5", "--theme.textColor", "#18181B",
         "--theme.borderColor", "#E4E4E7", "--theme.dataframeBorderColor", "#E4E4E7",
         "--theme.dataframeHeaderBackgroundColor", "#F4F4F5", "--theme.baseRadius", "6px",
         "--theme.showWidgetBorder", "true", "--theme.showSidebarBorder", "true",
         "--theme.font", "Inter, -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif",
         "--theme.headingFontWeights", "600", "--theme.linkColor", "#0F172A",
         "--theme.sidebar.backgroundColor", "#F4F4F5"]


def main():
    p = argparse.ArgumentParser(description="Launches the web demo: analysis of a pcap file.")
    p.add_argument("--port", type=int, default=8501)
    p.add_argument("--max-upload-mb", type=int, default=2048, help="maximum size of an uploaded file")
    p.add_argument("--headless", action="store_true", help="does not open the browser (server only)")
    p.add_argument("--download-examples", action="store_true",
                   help="downloads the example captures (excerpts of CSE-CIC-IDS2018) to data/demo/, then exits")
    args = p.parse_args()
    if args.download_examples:
        from zeroday_ai.common import ROOT
        from zeroday_ai.demo.examples import download_all

        download_all(ROOT / "data" / "demo")
        return
    try:
        from streamlit.web import cli as stcli
    except ImportError:
        raise SystemExit("The demo needs extra dependencies: pip install -e \".[demo]\"") from None
    app = Path(__file__).with_name("app.py")
    sys.argv = ["streamlit", "run", str(app), "--server.port", str(args.port),
                "--server.maxUploadSize", str(args.max_upload_mb),
                "--browser.gatherUsageStats", "false", "--server.showEmailPrompt", "false",
                # clean interface: no "Deploy" button, no developer options, no external links
                "--client.toolbarMode", "viewer", "--client.showErrorLinks", "false",
                *THEME]
    if args.headless:
        sys.argv += ["--server.headless", "true"]
    sys.exit(stcli.main())


if __name__ == "__main__":
    main()
