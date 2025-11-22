"""
Advanced System Health & Security Diagnostic Tool - GUI Version
Comprehensive system checker for drivers, malware, and system integrity
Built with tkinter for cross-platform compatibility
"""

import sys
import os
import platform
import subprocess
import hashlib
import json
import time
import threading
from pathlib import Path
from datetime import datetime
from typing import Dict, List, Tuple, Optional
import ctypes
import tkinter as tk
from tkinter import ttk, scrolledtext, messagebox, filedialog
from queue import Queue


class DiagnosticGUI:
    """Main GUI application for system diagnostics"""
    
    def __init__(self):
        self.root = tk.Tk()
        self.root.title("System Health & Security Diagnostic Tool")
        self.root.geometry("1000x700")
        self.root.minsize(900, 600)
        
        # Diagnostic engine
        self.diagnostics = SystemDiagnostics(self)
        
        # Status tracking
        self.scanning = False
        self.scan_thread = None
        self.log_queue = Queue()
        
        # UI Components
        self.progress_var = tk.DoubleVar()
        self.status_var = tk.StringVar(value="Ready")
        
        # Create UI
        self._create_ui()
        
        # Start log queue processor
        self.root.after(100, self._process_log_queue)
        
    def _create_ui(self):
        """Create the user interface"""
        # Style configuration
        style = ttk.Style()
        style.theme_use('clam')
        
        # Configure colors
        style.configure('Success.TLabel', foreground='#2ecc71', font=('Arial', 10, 'bold'))
        style.configure('Warning.TLabel', foreground='#f39c12', font=('Arial', 10, 'bold'))
        style.configure('Error.TLabel', foreground='#e74c3c', font=('Arial', 10, 'bold'))
        style.configure('Info.TLabel', foreground='#3498db', font=('Arial', 10, 'bold'))
        
        # Header
        header_frame = tk.Frame(self.root, bg='#2c3e50', height=80)
        header_frame.pack(fill=tk.X)
        header_frame.pack_propagate(False)
        
        title_label = tk.Label(
            header_frame,
            text="🔍 System Health & Security Diagnostic",
            font=('Arial', 18, 'bold'),
            bg='#2c3e50',
            fg='white'
        )
        title_label.pack(pady=20)
        
        # Main container
        main_frame = ttk.Frame(self.root, padding="10")
        main_frame.pack(fill=tk.BOTH, expand=True)
        
        # Left panel - Controls
        left_panel = ttk.Frame(main_frame, width=250)
        left_panel.pack(side=tk.LEFT, fill=tk.Y, padx=(0, 10))
        left_panel.pack_propagate(False)
        
        self._create_control_panel(left_panel)
        
        # Right panel - Output
        right_panel = ttk.Frame(main_frame)
        right_panel.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        
        self._create_output_panel(right_panel)
        
        # Bottom status bar
        self._create_status_bar()
        
    def _create_control_panel(self, parent):
        """Create control panel with scan options"""
        # System Info Section
        info_frame = ttk.LabelFrame(parent, text="System Information", padding="10")
        info_frame.pack(fill=tk.X, pady=(0, 10))
        
        sys_info = [
            ("OS:", f"{platform.system()} {platform.release()}"),
            ("Architecture:", platform.machine()),
            ("Python:", f"{sys.version_info.major}.{sys.version_info.minor}"),
            ("Admin:", "Yes" if self.diagnostics.is_admin else "No")
        ]
        
        for label, value in sys_info:
            frame = ttk.Frame(info_frame)
            frame.pack(fill=tk.X, pady=2)
            ttk.Label(frame, text=label, font=('Arial', 9, 'bold')).pack(side=tk.LEFT)
            ttk.Label(frame, text=value, font=('Arial', 9)).pack(side=tk.LEFT, padx=(5, 0))
        
        # Scan Options Section
        options_frame = ttk.LabelFrame(parent, text="Scan Options", padding="10")
        options_frame.pack(fill=tk.X, pady=(0, 10))
        
        self.scan_options = {
            'drivers': tk.BooleanVar(value=True),
            'processes': tk.BooleanVar(value=True),
            'startup': tk.BooleanVar(value=True),
            'network': tk.BooleanVar(value=True),
            'files': tk.BooleanVar(value=True),
            'integrity': tk.BooleanVar(value=True),
            'hidden': tk.BooleanVar(value=True),
            'performance': tk.BooleanVar(value=True)
        }
        
        scan_checks = [
            ('drivers', '🔧 Driver Status'),
            ('processes', '⚙️ Process Analysis'),
            ('startup', '🚀 Startup Programs'),
            ('network', '🌐 Network Connections'),
            ('files', '📁 File Integrity'),
            ('integrity', '🛡️ System Integrity'),
            ('hidden', '👁️ Hidden Files'),
            ('performance', '📊 Performance')
        ]
        
        for key, label in scan_checks:
            ttk.Checkbutton(
                options_frame,
                text=label,
                variable=self.scan_options[key]
            ).pack(anchor=tk.W, pady=2)
        
        # Quick Actions
        ttk.Button(
            options_frame,
            text="Select All",
            command=self._select_all_options
        ).pack(fill=tk.X, pady=(10, 2))
        
        ttk.Button(
            options_frame,
            text="Deselect All",
            command=self._deselect_all_options
        ).pack(fill=tk.X, pady=2)
        
        # Scan Controls
        controls_frame = ttk.LabelFrame(parent, text="Scan Controls", padding="10")
        controls_frame.pack(fill=tk.X, pady=(0, 10))
        
        self.start_btn = ttk.Button(
            controls_frame,
            text="▶ Start Full Scan",
            command=self._start_scan,
            style='Accent.TButton'
        )
        self.start_btn.pack(fill=tk.X, pady=2)
        
        self.stop_btn = ttk.Button(
            controls_frame,
            text="⏹ Stop Scan",
            command=self._stop_scan,
            state=tk.DISABLED
        )
        self.stop_btn.pack(fill=tk.X, pady=2)
        
        ttk.Button(
            controls_frame,
            text="🗑️ Clear Output",
            command=self._clear_output
        ).pack(fill=tk.X, pady=2)
        
        ttk.Button(
            controls_frame,
            text="💾 Save Report",
            command=self._save_report
        ).pack(fill=tk.X, pady=2)
        
        ttk.Button(
            controls_frame,
            text="📋 View Summary",
            command=self._show_summary
        ).pack(fill=tk.X, pady=2)
        
        # Help button
        ttk.Button(
            parent,
            text="❓ Help",
            command=self._show_help
        ).pack(fill=tk.X, pady=(10, 0))
        
    def _create_output_panel(self, parent):
        """Create output panel with tabs"""
        notebook = ttk.Notebook(parent)
        notebook.pack(fill=tk.BOTH, expand=True)
        
        # Console Tab
        console_frame = ttk.Frame(notebook)
        notebook.add(console_frame, text="📋 Console Output")
        
        self.console_output = scrolledtext.ScrolledText(
            console_frame,
            wrap=tk.WORD,
            font=('Consolas', 9),
            bg='#1e1e1e',
            fg='#d4d4d4',
            insertbackground='white'
        )
        self.console_output.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)
        
        # Configure tags for colored output
        self.console_output.tag_config('success', foreground='#4ec9b0')
        self.console_output.tag_config('error', foreground='#f48771')
        self.console_output.tag_config('warning', foreground='#dcdcaa')
        self.console_output.tag_config('info', foreground='#569cd6')
        self.console_output.tag_config('header', foreground='#c586c0', font=('Consolas', 10, 'bold'))
        
        # Issues Tab
        issues_frame = ttk.Frame(notebook)
        notebook.add(issues_frame, text="⚠️ Issues Found")
        
        # Issues treeview
        issues_columns = ('Severity', 'Type', 'Description')
        self.issues_tree = ttk.Treeview(issues_frame, columns=issues_columns, show='tree headings', height=15)
        
        self.issues_tree.heading('#0', text='#')
        self.issues_tree.heading('Severity', text='Severity')
        self.issues_tree.heading('Type', text='Type')
        self.issues_tree.heading('Description', text='Description')
        
        self.issues_tree.column('#0', width=50)
        self.issues_tree.column('Severity', width=100)
        self.issues_tree.column('Type', width=120)
        self.issues_tree.column('Description', width=500)
        
        issues_scrollbar = ttk.Scrollbar(issues_frame, orient=tk.VERTICAL, command=self.issues_tree.yview)
        self.issues_tree.configure(yscrollcommand=issues_scrollbar.set)
        
        self.issues_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=(5, 0), pady=5)
        issues_scrollbar.pack(side=tk.RIGHT, fill=tk.Y, pady=5, padx=(0, 5))
        
        # Bind double-click to show fix
        self.issues_tree.bind('<Double-1>', self._show_fix_details)
        
        # Recommendations Tab
        recommendations_frame = ttk.Frame(notebook)
        notebook.add(recommendations_frame, text="✅ Recommendations")
        
        self.recommendations_text = scrolledtext.ScrolledText(
            recommendations_frame,
            wrap=tk.WORD,
            font=('Arial', 10),
            bg='#f8f9fa'
        )
        self.recommendations_text.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)
        
    def _create_status_bar(self):
        """Create status bar at bottom"""
        status_frame = ttk.Frame(self.root)
        status_frame.pack(side=tk.BOTTOM, fill=tk.X)
        
        # Progress bar
        self.progress_bar = ttk.Progressbar(
            status_frame,
            mode='determinate',
            variable=self.progress_var
        )
        self.progress_bar.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=5, pady=5)
        
        # Status label
        self.status_label = ttk.Label(
            status_frame,
            textvariable=self.status_var,
            relief=tk.SUNKEN,
            anchor=tk.W
        )
        self.status_label.pack(side=tk.RIGHT, padx=5, pady=5)
        
    # Control methods
    
    def _select_all_options(self):
        """Select all scan options"""
        for var in self.scan_options.values():
            var.set(True)
    
    def _deselect_all_options(self):
        """Deselect all scan options"""
        for var in self.scan_options.values():
            var.set(False)
    
    def _start_scan(self):
        """Start diagnostic scan"""
        if self.scanning:
            return
        
        # Check if any options selected
        if not any(var.get() for var in self.scan_options.values()):
            messagebox.showwarning("Warning", "Please select at least one scan option")
            return
        
        # Check admin privileges
        if not self.diagnostics.is_admin:
            response = messagebox.askyesno(
                "Administrator Required",
                "Some checks require administrator privileges.\n\n"
                "Continue with limited scan?",
                icon='warning'
            )
            if not response:
                return
        
        # Clear previous results
        self._clear_output()
        
        # Update UI
        self.scanning = True
        self.start_btn.config(state=tk.DISABLED)
        self.stop_btn.config(state=tk.NORMAL)
        self.status_var.set("Scanning...")
        self.progress_var.set(0)
        
        # Start scan in separate thread
        self.scan_thread = threading.Thread(target=self._run_scan_thread, daemon=True)
        self.scan_thread.start()
    
    def _run_scan_thread(self):
        """Run scan in background thread"""
        try:
            self.diagnostics.run_selected_scans(self.scan_options)
        except Exception as e:
            self.log(f"Error during scan: {e}", 'error')
        finally:
            self.root.after(0, self._scan_complete)
    
    def _stop_scan(self):
        """Stop current scan"""
        if self.scanning:
            self.scanning = False
            self.status_var.set("Scan stopped by user")
            self._scan_complete()
    
    def _scan_complete(self):
        """Handle scan completion"""
        self.scanning = False
        self.start_btn.config(state=tk.NORMAL)
        self.stop_btn.config(state=tk.DISABLED)
        self.status_var.set("Scan complete")
        self.progress_var.set(100)
        
        # Update issues tree
        self._populate_issues_tree()
        
        # Update recommendations
        self._populate_recommendations()
        
        # Show summary
        messagebox.showinfo(
            "Scan Complete",
            f"Diagnostic scan completed!\n\n"
            f"Issues found: {len(self.diagnostics.report.get('recommendations', []))}\n\n"
            f"Check the Issues and Recommendations tabs for details."
        )
    
    def _clear_output(self):
        """Clear console output"""
        self.console_output.delete('1.0', tk.END)
        self.issues_tree.delete(*self.issues_tree.get_children())
        self.recommendations_text.delete('1.0', tk.END)
    
    def _save_report(self):
        """Save diagnostic report to file"""
        if not self.diagnostics.report.get('recommendations'):
            messagebox.showinfo("Info", "No scan results to save. Run a scan first.")
            return
        
        filename = filedialog.asksaveasfilename(
            defaultextension=".json",
            filetypes=[("JSON files", "*.json"), ("Text files", "*.txt"), ("All files", "*.*")],
            initialfile=f"diagnostic_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
        )
        
        if filename:
            try:
                with open(filename, 'w') as f:
                    json.dump(self.diagnostics.report, f, indent=2)
                messagebox.showinfo("Success", f"Report saved to:\n{filename}")
            except Exception as e:
                messagebox.showerror("Error", f"Failed to save report:\n{e}")
    
    def _show_summary(self):
        """Show scan summary dialog"""
        if not self.diagnostics.report.get('recommendations'):
            messagebox.showinfo("Info", "No scan results available. Run a scan first.")
            return
        
        # Create summary window
        summary_win = tk.Toplevel(self.root)
        summary_win.title("Scan Summary")
        summary_win.geometry("600x400")
        summary_win.transient(self.root)
        
        # Summary content
        summary_frame = ttk.Frame(summary_win, padding="20")
        summary_frame.pack(fill=tk.BOTH, expand=True)
        
        ttk.Label(
            summary_frame,
            text="📊 Diagnostic Scan Summary",
            font=('Arial', 14, 'bold')
        ).pack(pady=(0, 20))
        
        recommendations = self.diagnostics.report.get('recommendations', [])
        
        # Count by severity
        severity_counts = {'critical': 0, 'high': 0, 'medium': 0, 'low': 0}
        for rec in recommendations:
            severity = rec.get('severity', 'medium')
            severity_counts[severity] = severity_counts.get(severity, 0) + 1
        
        # Display counts
        for severity, count in severity_counts.items():
            if count > 0:
                color = {'critical': '#e74c3c', 'high': '#e67e22', 'medium': '#f39c12', 'low': '#3498db'}[severity]
                frame = ttk.Frame(summary_frame)
                frame.pack(fill=tk.X, pady=5)
                
                canvas = tk.Canvas(frame, width=20, height=20, bg=color, highlightthickness=0)
                canvas.pack(side=tk.LEFT, padx=(0, 10))
                
                ttk.Label(
                    frame,
                    text=f"{severity.upper()}: {count} issue(s)",
                    font=('Arial', 11)
                ).pack(side=tk.LEFT)
        
        ttk.Button(
            summary_frame,
            text="Close",
            command=summary_win.destroy
        ).pack(pady=(20, 0))
    
    def _show_help(self):
        """Show help dialog"""
        help_text = """
System Health & Security Diagnostic Tool

HOW TO USE:
1. Select scan options from the left panel
2. Click "Start Full Scan" to begin diagnostics
3. Review results in the tabs:
   - Console Output: Real-time scan progress
   - Issues Found: List of detected problems
   - Recommendations: Fix instructions

SCAN OPTIONS:
• Driver Status: Check for missing or problematic drivers
• Process Analysis: Scan for suspicious processes
• Startup Programs: Check startup items for malware
• Network Connections: Detect suspicious network activity
• File Integrity: Verify system file integrity
• System Integrity: Check for system corruption
• Hidden Files: Scan for suspicious hidden files
• Performance: Check disk space and memory

TIPS:
• Run as Administrator for complete scan
• Double-click issues to see fix details
• Save reports for record keeping
• Regular scans help maintain system health

For best results, close other applications before scanning.
        """
        
        messagebox.showinfo("Help", help_text)
    
    def _populate_issues_tree(self):
        """Populate issues treeview with found problems"""
        self.issues_tree.delete(*self.issues_tree.get_children())
        
        recommendations = self.diagnostics.report.get('recommendations', [])
        
        for i, rec in enumerate(recommendations, 1):
            severity = rec.get('severity', 'medium').upper()
            issue_type = rec.get('type', 'unknown').capitalize()
            message = rec.get('message', 'No description')
            
            # Color code by severity
            tag = severity.lower()
            self.issues_tree.insert(
                '',
                tk.END,
                text=str(i),
                values=(severity, issue_type, message),
                tags=(tag,)
            )
        
        # Configure tags
        self.issues_tree.tag_configure('critical', foreground='#e74c3c')
        self.issues_tree.tag_configure('high', foreground='#e67e22')
        self.issues_tree.tag_configure('medium', foreground='#f39c12')
        self.issues_tree.tag_configure('low', foreground='#3498db')
    
    def _populate_recommendations(self):
        """Populate recommendations text"""
        self.recommendations_text.delete('1.0', tk.END)
        
        recommendations = self.diagnostics.report.get('recommendations', [])
        
        if not recommendations:
            self.recommendations_text.insert('1.0', "✅ No issues found! Your system appears healthy.")
            return
        
        # Sort by severity
        severity_order = {'critical': 0, 'high': 1, 'medium': 2, 'low': 3}
        sorted_recs = sorted(recommendations, key=lambda x: severity_order.get(x.get('severity', 'medium'), 999))
        
        for i, rec in enumerate(sorted_recs, 1):
            severity = rec.get('severity', 'medium').upper()
            issue_type = rec.get('type', 'unknown').capitalize()
            message = rec.get('message', 'No description')
            action = rec.get('action', 'Manual review required')
            
            self.recommendations_text.insert(tk.END, f"[{severity}] Issue #{i}\n", 'header')
            self.recommendations_text.insert(tk.END, f"Type: {issue_type}\n")
            self.recommendations_text.insert(tk.END, f"Problem: {message}\n")
            self.recommendations_text.insert(tk.END, f"Action: {action}\n\n")
            
            # Add specific fix instructions
            if rec['type'] == 'driver':
                self.recommendations_text.insert(tk.END, "How to fix:\n", 'bold')
                self.recommendations_text.insert(tk.END, 
                    "1. Open Device Manager (devmgmt.msc)\n"
                    "2. Look for devices with yellow exclamation marks\n"
                    "3. Right-click → Update driver\n"
                    "4. Or visit manufacturer website for latest drivers\n\n"
                )
            elif 'malware' in message.lower() or rec['type'] == 'security':
                self.recommendations_text.insert(tk.END, "How to fix:\n", 'bold')
                self.recommendations_text.insert(tk.END,
                    "1. Disconnect from internet immediately\n"
                    "2. Run Windows Defender full scan\n"
                    "3. Use Malwarebytes or similar tool\n"
                    "4. Check Task Scheduler for suspicious tasks\n"
                    "5. Review browser extensions\n\n"
                )
            
            self.recommendations_text.insert(tk.END, "-" * 80 + "\n\n")
        
        self.recommendations_text.tag_config('header', font=('Arial', 11, 'bold'), foreground='#2c3e50')
        self.recommendations_text.tag_config('bold', font=('Arial', 10, 'bold'))
    
    def _show_fix_details(self, event):
        """Show detailed fix instructions for selected issue"""
        selection = self.issues_tree.selection()
        if not selection:
            return
        
        item = self.issues_tree.item(selection[0])
        issue_num = int(item['text']) - 1
        
        if issue_num < len(self.diagnostics.report.get('recommendations', [])):
            rec = self.diagnostics.report['recommendations'][issue_num]
            
            # Create details window
            details_win = tk.Toplevel(self.root)
            details_win.title("Fix Details")
            details_win.geometry("600x400")
            details_win.transient(self.root)
            
            details_text = scrolledtext.ScrolledText(details_win, wrap=tk.WORD, font=('Arial', 10))
            details_text.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
            
            # Format details
            details_text.insert(tk.END, f"[{rec.get('severity', 'medium').upper()}] {rec.get('type', 'unknown').capitalize()} Issue\n\n", 'header')
            details_text.insert(tk.END, f"Problem:\n{rec.get('message', 'No description')}\n\n")
            details_text.insert(tk.END, f"Recommended Action:\n{rec.get('action', 'Manual review required')}\n\n")
            
            if 'devices' in rec:
                details_text.insert(tk.END, "Affected Devices:\n")
                for device in rec['devices'][:10]:
                    details_text.insert(tk.END, f"  • {device}\n")
            
            details_text.tag_config('header', font=('Arial', 12, 'bold'))
            details_text.config(state=tk.DISABLED)
    
    def _process_log_queue(self):
        """Process log messages from queue"""
        try:
            while True:
                message, tag = self.log_queue.get_nowait()
                self.console_output.insert(tk.END, message + '\n', tag)
                self.console_output.see(tk.END)
        except:
            pass
        
        # Schedule next check
        self.root.after(100, self._process_log_queue)
    
    def log(self, message: str, level: str = 'info'):
        """Thread-safe logging to console"""
        self.log_queue.put((message, level))
    
    def update_progress(self, value: float):
        """Update progress bar"""
        self.root.after(0, lambda: self.progress_var.set(value))
    
    def update_status(self, status: str):
        """Update status label"""
        self.root.after(0, lambda: self.status_var.set(status))
    
    def run(self):
        """Start the GUI"""
        self.root.mainloop()


class SystemDiagnostics:
    """Diagnostic engine - runs all checks"""
    
    def __init__(self, gui):
        self.gui = gui
        self.os_type = platform.system()
        self.is_admin = self._check_admin()
        self.report = {
            'timestamp': datetime.now().isoformat(),
            'system': {},
            'drivers': {},
            'security': {},
            'performance': {},
            'recommendations': []
        }
        self.stop_requested = False
    
    def _check_admin(self) -> bool:
        """Check if running with admin/root privileges"""
        try:
            if self.os_type == 'Windows':
                return ctypes.windll.shell32.IsUserAnAdmin() != 0
            else:
                return os.geteuid() == 0
        except:
            return False
    
    def run_command(self, command: List[str], timeout: int = 30) -> Tuple[bool, str]:
        """Run system command safely"""
        try:
            result = subprocess.run(
                command,
                capture_output=True,
                text=True,
                timeout=timeout,
                creationflags=subprocess.CREATE_NO_WINDOW if self.os_type == 'Windows' else 0
            )
            return True, result.stdout + result.stderr
        except Exception as e:
            return False, str(e)
    
    def run_selected_scans(self, options: Dict[str, tk.BooleanVar]):
        """Run selected diagnostic scans"""
        total_scans = sum(1 for var in options.values() if var.get())
        current_scan = 0
        
        self.gui.log("=" * 70, 'header')
        self.gui.log("Starting System Diagnostic Scan", 'header')
        self.gui.log("=" * 70, 'header')
        self.gui.log("")
        
        if options['drivers'].get():
            current_scan += 1
            self.gui.update_status(f"Checking drivers ({current_scan}/{total_scans})...")
            self.gui.update_progress((current_scan / total_scans) * 100)
            self.check_drivers()
        
        if options['processes'].get():
            current_scan += 1
            self.gui.update_status(f"Analyzing processes ({current_scan}/{total_scans})...")
            self.gui.update_progress((current_scan / total_scans) * 100)
            self.check_suspicious_processes()
        
        if options['startup'].get():
            current_scan += 1
            self.gui.update_status(f"Checking startup programs ({current_scan}/{total_scans})...")
            self.gui.update_progress((current_scan / total_scans) * 100)
            self.check_startup_programs()
        
        if options['network'].get():
            current_scan += 1
            self.gui.update_status(f"Analyzing network ({current_scan}/{total_scans})...")
            self.gui.update_progress((current_scan / total_scans) * 100)
            self.check_network_connections()
        
        if options['files'].get():
            current_scan += 1
            self.gui.update_status(f"Checking file integrity ({current_scan}/{total_scans})...")
            self.gui.update_progress((current_scan / total_scans) * 100)
            self.check_file_integrity()
        
        if options['integrity'].get():
            current_scan += 1
            self.gui.update_status(f"Verifying system integrity ({current_scan}/{total_scans})...")
            self.gui.update_progress((current_scan / total_scans) * 100)
            self.check_system_integrity()
        
        if options['hidden'].get():
            current_scan += 1
            self.gui.update_status(f"Scanning hidden files ({current_scan}/{total_scans})...")
            self.gui.update_progress((current_scan / total_scans) * 100)
            self.check_hidden_files()
        
        if options['performance'].get():
            current_scan += 1
            self.gui.update_status(f"Checking performance ({current_scan}/{total_scans})...")
            self.gui.update_progress((current_scan / total_scans) * 100)
            self.check_performance()
        
        self.gui.log("")
        self.gui.log("=" * 70, 'header')
        self.gui.log("Scan Complete!", 'success')
        self.gui.log("=" * 70, 'header')
    
    # Individual check methods (simplified versions)
    
    def check_drivers(self):
        """Check system drivers"""
        self.gui.log("🔧 DRIVER STATUS CHECK", 'header')
        self.gui.log("")
        
        if self.os_type == 'Windows':
            self.gui.log("Scanning Windows drivers...", 'info')
            
            # Check for problem devices
            success, output = self.run_command([
                'powershell', '-Command',
                "Get-WmiObject Win32_PnPEntity | Where-Object {$_.ConfigManagerErrorCode -ne 0} | Select-Object Name, ConfigManagerErrorCode"
            ])
            
            if success and 'Name' in output:
                lines = [l.strip() for l in output.split('\n') if l.strip() and 'Name' not in l and '---' not in l]
                problem_count = len(lines)
                
                if problem_count > 0:
                    self.gui.log(f"❌ Found {problem_count} devices with driver issues", 'error')
                    for line in lines[:5]:
                        self.gui.log(f"  • {line}", 'warning')
                    
                    self.report['recommendations'].append({
                        'type': 'driver',
                        'severity': 'high',
                        'message': f'{problem_count} devices have driver problems',
                        'action': 'Update drivers via Device Manager or manufacturer website',
                        'devices': lines
                    })
                else:
                    self.gui.log("✅ No driver issues detected", 'success')
            else:
                self.gui.log("⚠️  Could not check driver status", 'warning')
        else:
            self.gui.log("ℹ️  Driver check for Linux/Mac - use system tools", 'info')
        
        self.gui.log("")
    
    def check_suspicious_processes(self):
        """Check for suspicious processes"""
        self.gui.log("⚙️ PROCESS SECURITY ANALYSIS", 'header')
        self.gui.log("")
        
        self.gui.log("Analyzing running processes...", 'info')
        
        suspicious_patterns = [
            'keylog', 'cryptolock', 'ransomware', 'trojan', 'backdoor',
            'rootkit', 'miner', 'coinminer', 'xmrig', 'payload'
        ]
        
        suspicious_found = []
        
        if self.os_type == 'Windows':
            success, output = self.run_command([
                'powershell', '-Command',
                'Get-Process | Select-Object ProcessName | Format-List'
            ])
        else:
            success, output = self.run_command(['ps', 'aux'])
        
        if success:
            output_lower = output.lower()
            for pattern in suspicious_patterns:
                if pattern in output_lower:
                    suspicious_found.append(pattern)
        
        if suspicious_found:
            self.gui.log(f"❌ Suspicious process patterns detected: {', '.join(suspicious_found)}", 'error')
            self.report['recommendations'].append({
                'type': 'security',
                'severity': 'critical',
                'message': 'Suspicious processes detected',
                'patterns': suspicious_found,
                'action': 'Run full antivirus scan immediately'
            })
        else:
            self.gui.log("✅ No suspicious process names detected", 'success')
        
        self.gui.log("")
    
    def check_startup_programs(self):
        """Check startup programs"""
        self.gui.log("🚀 STARTUP PROGRAMS ANALYSIS", 'header')
        self.gui.log("")
        
        self.gui.log("Scanning startup programs...", 'info')
        
        suspicious_locations = []
        
        if self.os_type == 'Windows':
            # Check registry startup
            success, output = self.run_command([
                'reg', 'query',
                r'HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'
            ])
            
            if success:
                suspicious_dirs = ['temp', 'appdata\\local\\temp', 'recycler']
                for suspicious in suspicious_dirs:
                    if suspicious in output.lower():
                        self.gui.log(f"⚠️  Startup program in suspicious location: {suspicious}", 'warning')
                        suspicious_locations.append(suspicious)
                
                if not suspicious_locations:
                    self.gui.log("✅ No suspicious startup locations detected", 'success')
            else:
                self.gui.log("⚠️  Could not check startup programs", 'warning')
        
        if suspicious_locations:
            self.report['recommendations'].append({
                'type': 'security',
                'severity': 'high',
                'message': 'Startup programs in suspicious locations',
                'locations': suspicious_locations,
                'action': 'Review and remove unauthorized startup programs'
            })
        
        self.gui.log("")
    
    def check_network_connections(self):
        """Check network connections"""
        self.gui.log("🌐 NETWORK CONNECTION ANALYSIS", 'header')
        self.gui.log("")
        
        self.gui.log("Analyzing active network connections...", 'info')
        
        if self.os_type == 'Windows':
            success, output = self.run_command(['netstat', '-ano'])
        else:
            success, output = self.run_command(['netstat', '-tunapl'])
        
        if success:
            lines = output.split('\n')
            established = [l for l in lines if 'ESTABLISHED' in l]
            listening = [l for l in lines if 'LISTENING' in l or 'LISTEN' in l]
            
            self.gui.log(f"ℹ️  Active connections: {len(established)}", 'info')
            self.gui.log(f"ℹ️  Listening ports: {len(listening)}", 'info')
            
            # Check for suspicious ports
            suspicious_ports = ['4444', '5555', '6666', '7777', '31337', '12345']
            found_suspicious = []
            
            for port in suspicious_ports:
                if any(port in line for line in lines):
                    found_suspicious.append(port)
            
            if found_suspicious:
                self.gui.log(f"❌ Suspicious ports detected: {', '.join(found_suspicious)}", 'error')
                self.report['recommendations'].append({
                    'type': 'security',
                    'severity': 'critical',
                    'message': 'Known malware ports detected',
                    'ports': found_suspicious,
                    'action': 'Disconnect from network and run full malware scan'
                })
            else:
                self.gui.log("✅ No known malware ports detected", 'success')
        else:
            self.gui.log("⚠️  Could not analyze network connections", 'warning')
        
        self.gui.log("")
    
    def check_file_integrity(self):
        """Check file integrity"""
        self.gui.log("📁 FILE INTEGRITY CHECK", 'header')
        self.gui.log("")
        
        if self.os_type == 'Windows':
            if self.is_admin:
                self.gui.log("Running System File Checker (this may take a few minutes)...", 'info')
                success, output = self.run_command(['sfc', '/verifyonly'], timeout=180)
                
                if success:
                    if 'found corrupt files' in output.lower() or 'found integrity violations' in output.lower():
                        self.gui.log("❌ Corrupted system files detected!", 'error')
                        self.report['recommendations'].append({
                            'type': 'integrity',
                            'severity': 'high',
                            'message': 'System file corruption detected',
                            'action': 'Run "sfc /scannow" as administrator to repair files'
                        })
                    else:
                        self.gui.log("✅ System file integrity verified", 'success')
                else:
                    self.gui.log("⚠️  Could not complete file integrity check", 'warning')
            else:
                self.gui.log("⚠️  Administrator privileges required for full integrity check", 'warning')
        else:
            self.gui.log("ℹ️  File integrity check varies by distribution", 'info')
        
        self.gui.log("")
    
    def check_system_integrity(self):
        """Check system integrity"""
        self.gui.log("🛡️ SYSTEM INTEGRITY CHECK", 'header')
        self.gui.log("")
        
        if self.os_type == 'Windows' and self.is_admin:
            self.gui.log("Checking Windows component store...", 'info')
            success, output = self.run_command(['dism', '/online', '/cleanup-image', '/scanhealth'], timeout=120)
            
            if success:
                if 'repairable' in output.lower():
                    self.gui.log("⚠️  System corruption detected but repairable", 'warning')
                    self.report['recommendations'].append({
                        'type': 'integrity',
                        'severity': 'medium',
                        'message': 'Windows component store issues detected',
                        'action': 'Run "DISM /Online /Cleanup-Image /RestoreHealth" as administrator'
                    })
                else:
                    self.gui.log("✅ System integrity verified", 'success')
            else:
                self.gui.log("⚠️  Could not verify system integrity", 'warning')
        else:
            self.gui.log("ℹ️  Administrator privileges required", 'warning')
        
        self.gui.log("")
    
    def check_hidden_files(self):
        """Check for suspicious hidden files"""
        self.gui.log("👁️ HIDDEN FILE ANALYSIS", 'header')
        self.gui.log("")
        
        self.gui.log("Scanning for suspicious hidden files...", 'info')
        
        if self.os_type == 'Windows':
            critical_paths = [
                os.path.expandvars(r'%TEMP%'),
                os.path.expandvars(r'%APPDATA%')
            ]
        else:
            critical_paths = ['/tmp', str(Path.home())]
        
        suspicious_count = 0
        
        for path in critical_paths:
            if os.path.exists(path):
                try:
                    for item in Path(path).iterdir():
                        if item.name.startswith('.') and item.is_file():
                            stat = item.stat()
                            if stat.st_size > 1024 * 1024:  # Larger than 1MB
                                age_days = (time.time() - stat.st_ctime) / 86400
                                if age_days < 7:  # Created in last 7 days
                                    suspicious_count += 1
                except PermissionError:
                    continue
        
        if suspicious_count > 0:
            self.gui.log(f"⚠️  Found {suspicious_count} suspicious hidden files", 'warning')
            self.report['recommendations'].append({
                'type': 'security',
                'severity': 'medium',
                'message': f'{suspicious_count} suspicious hidden files found',
                'action': 'Review and scan these files with antivirus'
            })
        else:
            self.gui.log("✅ No suspicious hidden files detected", 'success')
        
        self.gui.log("")
    
    def check_performance(self):
        """Check system performance"""
        self.gui.log("📊 PERFORMANCE ANALYSIS", 'header')
        self.gui.log("")
        
        # Check disk space
        self.gui.log("Checking disk space...", 'info')
        
        if self.os_type == 'Windows':
            success, output = self.run_command([
                'powershell', '-Command',
                'Get-PSDrive C | Select-Object @{N="Free(GB)";E={[math]::Round($_.Free/1GB,2)}}'
            ])
            
            if success:
                try:
                    # Extract free space value
                    for line in output.split('\n'):
                        if line.strip() and line.strip().replace('.', '').isdigit():
                            free_gb = float(line.strip())
                            
                            if free_gb < 10:
                                self.gui.log(f"❌ Critical: Only {free_gb:.2f}GB free on C: drive", 'error')
                                self.report['recommendations'].append({
                                    'type': 'performance',
                                    'severity': 'high',
                                    'message': f'Low disk space: {free_gb:.2f}GB free',
                                    'action': 'Free up disk space or expand storage'
                                })
                            elif free_gb < 20:
                                self.gui.log(f"⚠️  Warning: Only {free_gb:.2f}GB free on C: drive", 'warning')
                            else:
                                self.gui.log(f"✅ Disk space OK: {free_gb:.2f}GB free", 'success')
                            break
                except:
                    self.gui.log("⚠️  Could not parse disk space", 'warning')
        
        # Check memory
        self.gui.log("Checking memory usage...", 'info')
        
        if self.os_type == 'Windows':
            success, output = self.run_command([
                'powershell', '-Command',
                '$os = Get-CimInstance Win32_OperatingSystem; [math]::Round(($os.TotalVisibleMemorySize-$os.FreePhysicalMemory)/$os.TotalVisibleMemorySize*100,1)'
            ])
            
            if success:
                try:
                    mem_percent = float(output.strip())
                    if mem_percent > 90:
                        self.gui.log(f"⚠️  High memory usage: {mem_percent}%", 'warning')
                    else:
                        self.gui.log(f"✅ Memory usage OK: {mem_percent}%", 'success')
                except:
                    pass
        
        self.gui.log("")


def main():
    """Main entry point"""
    try:
        app = DiagnosticGUI()
        app.run()
    except Exception as e:
        print(f"Error starting application: {e}")
        messagebox.showerror("Error", f"Failed to start application:\n{e}")


if __name__ == "__main__":
    main()