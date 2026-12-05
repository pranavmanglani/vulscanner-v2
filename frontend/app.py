
import threading
import queue
import customtkinter as ctk

from database.db import initialize_database, save_scan, get_recent_scans
from scanner.http_scanner import scan_http_target
from core.ai_analyst import analyze_scan


ctk.set_appearance_mode("dark")
ctk.set_default_color_theme("blue")


class VULNEXApp(ctk.CTk):
    def __init__(self):
        super().__init__()

        self.title("VULNEX AI | Web Security Intelligence")
        self.geometry("1180x760")
        self.minsize(980, 650)

        initialize_database()

        self.events = queue.Queue()
        self.last_scan_result = None

        self._build_ui()
        self.after(150, self._process_events)
        self.refresh_history()

    def _build_ui(self):
        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(0, weight=1)

        sidebar = ctk.CTkFrame(self, width=220, corner_radius=0)
        sidebar.grid(row=0, column=0, sticky="nsew")
        sidebar.grid_propagate(False)

        ctk.CTkLabel(
            sidebar,
            text="VULNEX",
            font=ctk.CTkFont(size=28, weight="bold"),
            text_color="#48B9F4"
        ).pack(anchor="w", padx=22, pady=(28, 0))

        ctk.CTkLabel(
            sidebar,
            text="AI SECURITY ANALYST",
            font=ctk.CTkFont(size=10, weight="bold"),
            text_color="#8B9AAD"
        ).pack(anchor="w", padx=23, pady=(0, 30))

        for label in (
            "Overview",
            "New assessment",
            "Findings",
            "Scan history",
            "Settings"
        ):
            ctk.CTkLabel(
                sidebar,
                text=label,
                anchor="w",
                font=ctk.CTkFont(size=14)
            ).pack(fill="x", padx=22, pady=11)

        ctk.CTkLabel(
            sidebar,
            text="VERSION 0.2.0",
            text_color="#718096",
            font=ctk.CTkFont(size=10)
        ).pack(side="bottom", anchor="w", padx=22, pady=20)

        main = ctk.CTkFrame(self, fg_color="transparent")
        main.grid(row=0, column=1, sticky="nsew", padx=28, pady=25)

        main.grid_columnconfigure(0, weight=1)
        main.grid_rowconfigure(4, weight=1)

        header = ctk.CTkFrame(main, fg_color="transparent")
        header.grid(row=0, column=0, sticky="ew", pady=(0, 22))

        ctk.CTkLabel(
            header,
            text="Security overview",
            font=ctk.CTkFont(size=27, weight="bold")
        ).pack(anchor="w")

        ctk.CTkLabel(
            header,
            text="Assess web security posture and understand your findings.",
            text_color="#9AA8B8"
        ).pack(anchor="w", pady=(4, 0))

        stats = ctk.CTkFrame(main, fg_color="transparent")
        stats.grid(row=1, column=0, sticky="ew", pady=(0, 20))

        for i in range(3):
            stats.grid_columnconfigure(i, weight=1)

        self.stat_scans = self._stat_card(
            stats, 0, "SAVED SCANS", "0"
        )

        self.stat_findings = self._stat_card(
            stats, 1, "LATEST FINDINGS", "—"
        )

        self.stat_status = self._stat_card(
            stats, 2, "ENGINE STATUS", "READY"
        )

        scan_card = ctk.CTkFrame(main, corner_radius=12)
        scan_card.grid(row=2, column=0, sticky="ew", pady=(0, 18))
        scan_card.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            scan_card,
            text="New web assessment",
            font=ctk.CTkFont(size=18, weight="bold")
        ).grid(row=0, column=0, sticky="w", padx=20, pady=(18, 10))

        self.target_entry = ctk.CTkEntry(
            scan_card,
            placeholder_text="https://your-authorized-target.example",
            height=42,
            font=ctk.CTkFont(size=14)
        )

        self.target_entry.grid(
            row=1, column=0, sticky="ew", padx=20, pady=(0, 12)
        )

        checks = ctk.CTkFrame(scan_card, fg_color="transparent")
        checks.grid(
            row=2, column=0, sticky="ew", padx=20, pady=(0, 12)
        )

        self.auth_var = ctk.BooleanVar(value=False)
        self.local_var = ctk.BooleanVar(value=False)

        ctk.CTkCheckBox(
            checks,
            text="I own this target or have explicit permission to assess it.",
            variable=self.auth_var
        ).pack(anchor="w", pady=4)

        ctk.CTkCheckBox(
            checks,
            text="This is a private/loopback lab target that I control.",
            variable=self.local_var
        ).pack(anchor="w", pady=4)

        self.scan_button = ctk.CTkButton(
            scan_card,
            text="Run security assessment",
            height=42,
            command=self.start_scan
        )

        self.scan_button.grid(
            row=3, column=0, sticky="ew", padx=20, pady=(0, 10)
        )

        self.ai_button = ctk.CTkButton(
            scan_card,
            text="AI Analysis",
            height=42,
            fg_color="#176B9B",
            hover_color="#12577F",
            command=self.start_ai_analysis,
            state="disabled"
        )

        self.ai_button.grid(
            row=4, column=0, sticky="ew", padx=20, pady=(0, 18)
        )

        self.status_label = ctk.CTkLabel(
            main,
            text="Ready. Only assess systems you are authorized to test.",
            text_color="#9AA8B8",
            anchor="w"
        )

        self.status_label.grid(
            row=3, column=0, sticky="ew", pady=(0, 10)
        )

        results_card = ctk.CTkFrame(main, corner_radius=12)
        results_card.grid(row=4, column=0, sticky="nsew")

        results_card.grid_columnconfigure(0, weight=1)
        results_card.grid_rowconfigure(1, weight=1)

        ctk.CTkLabel(
            results_card,
            text="Assessment findings / AI report",
            font=ctk.CTkFont(size=18, weight="bold")
        ).grid(row=0, column=0, sticky="w", padx=18, pady=15)

        self.results = ctk.CTkTextbox(
            results_card,
            wrap="word",
            font=ctk.CTkFont(size=13)
        )

        self.results.grid(
            row=1, column=0, sticky="nsew", padx=15, pady=(0, 15)
        )

        self.results.insert(
            "end",
            "No assessment has been run yet.\n\n"
            "VULNEX checks selected HTTP response security headers. "
            "It does not exploit vulnerabilities or crawl the target."
        )

        self.results.configure(state="disabled")

    def _stat_card(self, parent, column, label, value):
        card = ctk.CTkFrame(parent, corner_radius=10)

        card.grid(
            row=0,
            column=column,
            sticky="ew",
            padx=(0 if column == 0 else 7, 7)
        )

        ctk.CTkLabel(
            card,
            text=label,
            text_color="#9AA8B8",
            font=ctk.CTkFont(size=10, weight="bold")
        ).pack(anchor="w", padx=15, pady=(13, 4))

        value_label = ctk.CTkLabel(
            card,
            text=value,
            font=ctk.CTkFont(size=22, weight="bold")
        )

        value_label.pack(anchor="w", padx=15, pady=(0, 13))

        return value_label

    def start_scan(self):
        target = self.target_entry.get().strip()

        if not self.auth_var.get():
            self.status_label.configure(
                text="Please confirm that you own the target or have explicit permission.",
                text_color="#F0A34A"
            )
            return

        if not target:
            self.status_label.configure(
                text="Enter a target URL first.",
                text_color="#F0A34A"
            )
            return

        self.last_scan_result = None
        self.ai_button.configure(state="disabled")

        self.scan_button.configure(
            state="disabled",
            text="Assessing..."
        )

        self.stat_status.configure(text="SCANNING")

        self.status_label.configure(
            text="Validating scope and requesting target headers...",
            text_color="#69BFFF"
        )

        self._show_text("Assessment running. Please wait...")

        thread = threading.Thread(
            target=self._scan_worker,
            args=(
                target,
                self.auth_var.get(),
                self.local_var.get()
            ),
            daemon=True
        )

        thread.start()

    def _scan_worker(self, target, authorized, local_lab):
        try:
            result = scan_http_target(
                target,
                authorized,
                local_lab
            )

            save_scan(result)

            self.events.put(("scan_success", result))

        except Exception as exc:
            self.events.put(("scan_error", str(exc)))

    def start_ai_analysis(self):
        if self.last_scan_result is None:
            self.status_label.configure(
                text="Run an assessment before requesting AI analysis.",
                text_color="#F0A34A"
            )
            return

        result = self.last_scan_result

        scan_data = result.to_dict()

        scan_data["scanner"] = {
            "name": "VULNEX AI",
            "version": "0.2.0",
            "assessment_type": "HTTP response security-header assessment",
            "limitations": [
                "No vulnerability exploitation was performed.",
                "No website crawling was performed.",
                "No source-code analysis was performed.",
                "Only the initial HTTP response was assessed.",
                "Redirect destinations were not followed."
            ]
        }

        self.ai_button.configure(
            state="disabled",
            text="Analysing..."
        )

        self.scan_button.configure(state="disabled")
        self.stat_status.configure(text="AI ANALYSIS")

        self.status_label.configure(
            text="Gemini is analysing the scanner evidence...",
            text_color="#69BFFF"
        )

        self._show_text(
            "VULNEX AI ANALYSIS\n"
            "==============================\n\n"
            "Gemini is reviewing the scan findings and hosting fingerprint.\n"
            "This may take a little while..."
        )

        thread = threading.Thread(
            target=self._ai_worker,
            args=(scan_data,),
            daemon=True
        )

        thread.start()

    def _ai_worker(self, scan_data):
        try:
            report = analyze_scan(scan_data)
            self.events.put(("ai_success", report))

        except Exception as exc:
            self.events.put(("ai_error", str(exc)))

    def _process_events(self):
        try:
            while True:
                event, payload = self.events.get_nowait()

                if event == "scan_success":
                    self.last_scan_result = payload

                    self.scan_button.configure(
                        state="normal",
                        text="Run security assessment"
                    )

                    self.ai_button.configure(state="normal")

                    self._render_result(payload)

                    self.status_label.configure(
                        text="Assessment completed and saved. AI analysis is available.",
                        text_color="#65C98B"
                    )

                    self.stat_status.configure(text="SCAN COMPLETE")
                    self.refresh_history()

                elif event == "scan_error":
                    self.scan_button.configure(
                        state="normal",
                        text="Run security assessment"
                    )

                    self.ai_button.configure(state="disabled")

                    self._show_text(
                        f"Assessment could not be completed.\n\n{payload}"
                    )

                    self.status_label.configure(
                        text="Assessment failed. Review the message below.",
                        text_color="#F0A34A"
                    )

                    self.stat_status.configure(text="ERROR")

                elif event == "ai_success":
                    self.ai_button.configure(
                        state="normal",
                        text="AI Analysis"
                    )

                    self.scan_button.configure(state="normal")

                    self._show_text(payload)

                    self.status_label.configure(
                        text="AI analysis completed successfully.",
                        text_color="#65C98B"
                    )

                    self.stat_status.configure(text="ANALYSIS READY")

                elif event == "ai_error":
                    self.ai_button.configure(
                        state="normal",
                        text="AI Analysis"
                    )

                    self.scan_button.configure(state="normal")

                    self.status_label.configure(
                        text=f"AI analysis failed: {payload}",
                        text_color="#F0A34A"
                    )

                    self.stat_status.configure(text="AI ERROR")

        except queue.Empty:
            pass

        self.after(150, self._process_events)

    def _show_text(self, text):
        self.results.configure(state="normal")
        self.results.delete("1.0", "end")
        self.results.insert("end", text)
        self.results.configure(state="disabled")

    def _render_result(self, result):
        lines = [
            "VULNEX AI — WEB ASSESSMENT",
            "=" * 48,
            f"Target: {result.target}",
            f"HTTP status: {result.status_code}",
            f"Server: {result.server}",
            f"Completed: {result.scanned_at}",
            f"Findings: {len(result.findings)}",
            ""
        ]

        fingerprint = getattr(result, "hosting_fingerprint", None)

        if fingerprint:
            lines.extend([
                "HOSTING FINGERPRINT",
                "-" * 48,
                f"Provider: {fingerprint.get('provider', 'Unknown')}",
                f"Confidence: {fingerprint.get('confidence', 'Unknown')}",
                f"Evidence: {', '.join(fingerprint.get('evidence', [])) or 'None'}",
                f"Configuration: {fingerprint.get('header_configuration', 'Unknown')}",
                f"Limitations: {fingerprint.get('limitations', 'Unknown')}",
                ""
            ])

        if not result.findings:
            lines.extend([
                "No missing headers from the current VULNEX check set were observed.",
                "This is not proof that the application is secure.",
                ""
            ])

        for index, finding in enumerate(result.findings, 1):
            lines.extend([
                f"{index}. {finding.title}",
                f"Severity: {finding.severity} | Confidence: {finding.confidence}",
                f"Description: {finding.description}",
                f"Evidence: {finding.evidence}",
                f"Recommendation: {finding.recommendation}",
                f"Affected URL: {finding.affected_url}",
                "-" * 48,
                ""
            ])

        self._show_text("\n".join(lines))
        self.stat_findings.configure(text=str(len(result.findings)))

    def refresh_history(self):
        rows = get_recent_scans()
        self.stat_scans.configure(text=str(len(rows)))


if __name__ == "__main__":
    app = VULNEXApp()
    app.mainloop()

