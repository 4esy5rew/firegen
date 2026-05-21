"""Tkinter GUI for secure firewall command generation with multiple rules."""

from __future__ import annotations

import tkinter as tk
from tkinter import ttk
from pathlib import Path
import uuid
from typing import Callable

from generator import RuleInput, generate_command
from generator import SecurityPolicy, generate_security_policy
from validation import (
    ValidationError,
    validate_action,
    validate_backend,
    validate_direction,
    validate_interface_or_empty,
    validate_ip_or_empty,
    validate_port,
    validate_protocol,
)


class PlaceholderEntry(ttk.Entry):
    """Entry widget with placeholder text support."""

    def __init__(self, parent: tk.Widget, placeholder: str = "", **kwargs) -> None:
        super().__init__(parent, **kwargs)
        self.placeholder = placeholder
        self.placeholder_active = False
        self.bind("<FocusIn>", self._on_focus_in)
        self.bind("<FocusOut>", self._on_focus_out)
        self._show_placeholder()

    def _show_placeholder(self) -> None:
        if not self.get() and self.placeholder:
            self.placeholder_active = True
            super().insert(0, self.placeholder)
            self.configure(foreground="gray")

    def _on_focus_in(self, _event: tk.Event) -> None:
        if self.placeholder_active:
            super().delete(0, tk.END)
            self.placeholder_active = False
            self.configure(foreground="black")

    def _on_focus_out(self, _event: tk.Event) -> None:
        if not super().get():
            self._show_placeholder()

    def get(self) -> str:
        if self.placeholder_active:
            return ""
        return super().get()


class RuleRow:
    """Represents a single firewall rule input row."""

    def __init__(self, parent: ttk.Frame, row_id: str, on_delete: Callable[[str], None]) -> None:
        self.row_id = row_id
        self.parent = parent
        self.on_delete = on_delete

        self.action_var = tk.StringVar(value="allow")
        self.protocol_var = tk.StringVar(value="tcp")
        self.direction_var = tk.StringVar(value="inbound")

        self.frame = ttk.Frame(parent, padding=(0, 0, 0, 6))
        self.port_entry: PlaceholderEntry | None = None
        self.source_ip_entry: PlaceholderEntry | None = None
        self.destination_ip_entry: PlaceholderEntry | None = None
        self.interface_var = tk.StringVar(value="")
        self.interface_entry: ttk.Combobox | None = None

        self._build_row()

    def _build_row(self) -> None:
        self.frame.columnconfigure(0, weight=0)
        self.frame.columnconfigure(1, weight=0)
        self.frame.columnconfigure(2, weight=0)
        self.frame.columnconfigure(3, weight=0)
        self.frame.columnconfigure(4, weight=0)
        self.frame.columnconfigure(5, weight=0)
        self.frame.columnconfigure(6, weight=1)
        self.frame.columnconfigure(7, weight=0)
        self.frame.columnconfigure(8, weight=0)
        self.frame.columnconfigure(9, weight=0)
        self.frame.columnconfigure(10, weight=1)
        self.frame.columnconfigure(11, weight=0)
        self.frame.columnconfigure(12, weight=1)
        self.frame.columnconfigure(13, weight=0)
        self.frame.columnconfigure(14, weight=1)

        ttk.Button(self.frame, text="🗑", width=3, command=self._on_delete).grid(
            row=0, column=0, sticky=tk.W, padx=(0, 8), pady=4
        )

        ttk.Label(self.frame, text="Action:").grid(row=0, column=1, sticky=tk.W, padx=(0, 4), pady=4)
        ttk.Combobox(
            self.frame,
            textvariable=self.action_var,
            values=["allow", "deny"],
            state="readonly",
            width=8,
        ).grid(row=0, column=2, sticky=tk.W, padx=(0, 10), pady=4)

        ttk.Label(self.frame, text="Proto:").grid(row=0, column=3, sticky=tk.W, padx=(0, 4), pady=4)
        ttk.Combobox(
            self.frame,
            textvariable=self.protocol_var,
            values=["tcp", "udp"],
            state="readonly",
            width=8,
        ).grid(row=0, column=4, sticky=tk.W, padx=(0, 10), pady=4)

        ttk.Label(self.frame, text="Port:").grid(row=0, column=5, sticky=tk.W, padx=(0, 4), pady=4)
        self.port_entry = PlaceholderEntry(self.frame, placeholder="", width=16)
        self.port_entry.grid(row=0, column=6, sticky=tk.EW, padx=(0, 10), pady=4)

        ttk.Label(self.frame, text="Direction:").grid(row=0, column=7, sticky=tk.W, padx=(0, 4), pady=4)
        ttk.Combobox(
            self.frame,
            textvariable=self.direction_var,
            values=["inbound", "outbound", "both"],
            state="readonly",
            width=12,
        ).grid(row=0, column=8, sticky=tk.W, padx=(0, 10), pady=4)

        ttk.Label(self.frame, text="Source IP:").grid(row=0, column=9, sticky=tk.W, padx=(0, 4), pady=4)
        self.source_ip_entry = PlaceholderEntry(self.frame, placeholder="", width=18)
        self.source_ip_entry.grid(row=0, column=10, sticky=tk.EW, padx=(0, 10), pady=4)

        ttk.Label(self.frame, text="Destination IP:").grid(row=0, column=11, sticky=tk.W, padx=(0, 4), pady=4)
        self.destination_ip_entry = PlaceholderEntry(self.frame, placeholder="", width=18)
        self.destination_ip_entry.grid(row=0, column=12, sticky=tk.EW, padx=(0, 10), pady=4)

        ttk.Label(self.frame, text="Interface:").grid(row=0, column=13, sticky=tk.W, padx=(0, 4), pady=4)
        self.interface_entry = ttk.Combobox(self.frame, textvariable=self.interface_var, state="readonly", width=12)
        self.interface_entry.grid(row=0, column=14, sticky=tk.EW, padx=(0, 10), pady=4)

    def set_interface_options(self, interfaces: list[str]) -> None:
        if self.interface_entry is not None:
            self.interface_entry.configure(values=[""] + interfaces)

    def _on_delete(self) -> None:
        self.on_delete(self.row_id)

    def pack(self, **kwargs: object) -> None:
        self.frame.pack(**kwargs)

    def destroy(self) -> None:
        self.frame.destroy()

    def collect_and_validate(self, backend: str) -> RuleInput:
        action = validate_action(self.action_var.get())
        protocol = validate_protocol(self.protocol_var.get())
        port = validate_port(self.port_entry.get() if self.port_entry else "")
        direction = validate_direction(self.direction_var.get())
        source_ip = validate_ip_or_empty(self.source_ip_entry.get() if self.source_ip_entry else "", "Quell-IP")
        destination_ip = validate_ip_or_empty(self.destination_ip_entry.get() if self.destination_ip_entry else "", "Ziel-IP")
        interface = validate_interface_or_empty(self.interface_var.get())

        return RuleInput(
            action=action,
            protocol=protocol,
            port=port,
            direction=direction,
            source_ip=source_ip,
            destination_ip=destination_ip,
            backend=backend,
            interface=interface,
        )


class FirewallGeneratorApp:
    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.root.title("Firewall Rule Generator")
        self.root.geometry("1550x820")

        self.backend_var = tk.StringVar(value="ufw")
        self.message_var = tk.StringVar(value="")
        self.inbound_policy_var = tk.StringVar(value="deny")
        self.outbound_policy_var = tk.StringVar(value="allow")

        self.policy_vars: dict[str, tk.BooleanVar] = {}
        self.available_interfaces = self._get_system_interfaces()

        self.rule_rows: dict[str, RuleRow] = {}
        self.rules_frame: ttk.Frame | None = None
        self.rules_canvas: tk.Canvas | None = None
        self.rules_scrollbar_y: ttk.Scrollbar | None = None
        self.rules_scrollbar_x: ttk.Scrollbar | None = None
        self.rules_window_id: int | None = None
        self.output_text: tk.Text | None = None
        self.add_rule_row: ttk.Frame | None = None

        self._build_ui()

    def _get_system_interfaces(self) -> list[str]:
        interfaces_path = Path("/sys/class/net")
        if not interfaces_path.exists():
            return []
        return sorted(entry.name for entry in interfaces_path.iterdir() if entry.is_dir())

    def _build_ui(self) -> None:
        main_container = ttk.Frame(self.root, padding=12)
        main_container.pack(fill=tk.BOTH, expand=True)
        main_container.columnconfigure(0, weight=1)
        main_container.rowconfigure(1, weight=1)

        selection_frame = ttk.Frame(main_container, padding=8)
        selection_frame.pack(fill=tk.X, pady=(0, 6))
        ttk.Label(selection_frame, text="Firewall Backend:").pack(side=tk.LEFT, padx=(4, 8))
        ttk.Radiobutton(selection_frame, text="ufw", variable=self.backend_var, value="ufw").pack(side=tk.LEFT, padx=4)
        ttk.Radiobutton(selection_frame, text="nftables", variable=self.backend_var, value="nftables").pack(side=tk.LEFT, padx=4)

        rules_frame = ttk.Frame(main_container, padding=8)
        rules_frame.pack(fill=tk.BOTH, expand=True, pady=(0, 10))
        rules_frame.columnconfigure(0, weight=1)
        rules_frame.rowconfigure(1, weight=1)
        rules_frame.rowconfigure(2, weight=0)

        policy_frame = ttk.Frame(rules_frame)
        policy_frame.grid(row=0, column=0, sticky=tk.EW, pady=(0, 6))
        policy_frame.columnconfigure(0, weight=1)
        policy_frame.columnconfigure(1, weight=1)

        policy_border = tk.Frame(policy_frame, bd=1, relief="solid")
        policy_border.grid(row=0, column=0, sticky=tk.NSEW)
        policy_border.columnconfigure(0, weight=1)

        options_frame = ttk.Frame(policy_border, padding=8)
        options_frame.grid(row=0, column=0, sticky=tk.EW)
        options_frame.columnconfigure(0, weight=1, uniform="policy")
        options_frame.columnconfigure(1, weight=1, uniform="policy")

        inbound_frame = ttk.Frame(options_frame, padding=0)
        inbound_frame.grid(row=0, column=0, sticky=tk.NSEW, padx=(0, 10))
        inbound_frame.columnconfigure(0, weight=1)

        outbound_frame = ttk.Frame(options_frame, padding=0)
        outbound_frame.grid(row=0, column=1, sticky=tk.NSEW)
        outbound_frame.columnconfigure(0, weight=1)

        ttk.Label(inbound_frame, text="Inbound").grid(row=0, column=0, sticky=tk.W, pady=(0, 4))
        ttk.Label(outbound_frame, text="Outbound").grid(row=0, column=0, sticky=tk.W, pady=(0, 4))

        ttk.Radiobutton(inbound_frame, text="deny", variable=self.inbound_policy_var, value="deny").grid(
            row=1, column=0, sticky=tk.W, pady=2
        )
        ttk.Radiobutton(inbound_frame, text="allow", variable=self.inbound_policy_var, value="allow").grid(
            row=2, column=0, sticky=tk.W, pady=2
        )

        ttk.Radiobutton(outbound_frame, text="deny", variable=self.outbound_policy_var, value="deny").grid(
            row=1, column=0, sticky=tk.W, pady=2
        )
        ttk.Radiobutton(outbound_frame, text="allow", variable=self.outbound_policy_var, value="allow").grid(
            row=2, column=0, sticky=tk.W, pady=2
        )

        toggle_row = ttk.Frame(policy_border)
        toggle_row.grid(row=1, column=0, sticky=tk.EW, padx=8, pady=(0, 8))
        toggle_row.columnconfigure(0, weight=1)
        toggle_row.columnconfigure(1, weight=1)

        toggle_keys = ["allow_loopback", "allow_established_related", "drop_invalid", "allow_icmp", "ipv6_enabled"]
        for index, key in enumerate(toggle_keys):
            row = index // 2
            column = index % 2
            self.policy_vars[key] = tk.BooleanVar(value=False)
            ttk.Checkbutton(toggle_row, text=self._policy_label(key), variable=self.policy_vars[key]).grid(
                row=row,
                column=column,
                sticky=tk.W,
                padx=(0, 24) if column == 0 else (0, 0),
                pady=4,
            )

        scroll_border = tk.Frame(rules_frame, bd=1, relief="solid")
        scroll_border.grid(row=1, column=0, sticky=tk.NSEW)
        scroll_border.columnconfigure(0, weight=1)
        scroll_border.rowconfigure(0, weight=1)

        scroll_container = ttk.Frame(scroll_border)
        scroll_container.grid(row=0, column=0, sticky=tk.NSEW)
        scroll_container.columnconfigure(0, weight=1)
        scroll_container.rowconfigure(0, weight=1)

        self.rules_canvas = tk.Canvas(scroll_container, highlightthickness=0, bg=self.root.cget("bg"))
        self.rules_scrollbar_y = ttk.Scrollbar(scroll_container, orient=tk.VERTICAL, command=self.rules_canvas.yview)
        self.rules_scrollbar_x = ttk.Scrollbar(scroll_container, orient=tk.HORIZONTAL, command=self.rules_canvas.xview)
        self.rules_frame = ttk.Frame(self.rules_canvas)

        self.rules_canvas.configure(
            yscrollcommand=self.rules_scrollbar_y.set,
            xscrollcommand=self.rules_scrollbar_x.set,
        )
        self.rules_window_id = self.rules_canvas.create_window((0, 0), window=self.rules_frame, anchor="nw")

        self.rules_canvas.grid(row=0, column=0, sticky=tk.NSEW)
        self.rules_scrollbar_y.grid(row=0, column=1, sticky=tk.NS)
        self.rules_scrollbar_x.grid(row=1, column=0, sticky=tk.EW)

        self.rules_frame.bind("<Configure>", self._on_rules_frame_configure)
        self.rules_canvas.bind("<Configure>", self._on_canvas_configure)
        self.root.bind_all("<MouseWheel>", self._on_mousewheel)
        self.root.bind_all("<Button-4>", self._on_mousewheel)
        self.root.bind_all("<Button-5>", self._on_mousewheel)

        self.add_rule_row = ttk.Frame(self.rules_frame)
        ttk.Button(self.add_rule_row, text="+ Add Rule", command=self._add_rule).pack(
            side=tk.LEFT, anchor=tk.W, padx=(6, 0)
        )

        self._add_rule()

        controls = ttk.Frame(main_container)
        controls.pack(fill=tk.X, pady=(0, 10))
        ttk.Button(controls, text="Generate All Rules", command=self.on_generate_all).pack(side=tk.LEFT, padx=(0, 8))

        output_frame = ttk.Frame(main_container, padding=12)
        output_frame.pack(fill=tk.BOTH, expand=False)
        output_frame.columnconfigure(0, weight=1)
        output_frame.rowconfigure(0, weight=1)

        self.output_text = tk.Text(output_frame, height=8, wrap="none", relief="flat", borderwidth=0, highlightthickness=0)
        output_scroll_y = ttk.Scrollbar(output_frame, orient=tk.VERTICAL, command=self.output_text.yview)
        output_scroll_x = ttk.Scrollbar(output_frame, orient=tk.HORIZONTAL, command=self.output_text.xview)
        self.output_text.configure(yscrollcommand=output_scroll_y.set, xscrollcommand=output_scroll_x.set)
        self.output_text.grid(row=0, column=0, sticky=tk.NSEW)
        output_scroll_y.grid(row=0, column=1, sticky=tk.NS)
        output_scroll_x.grid(row=1, column=0, sticky=tk.EW)
        self.output_text.configure(state="disabled")

        ttk.Label(output_frame, textvariable=self.message_var, foreground="#d9534f").grid(
            row=2, column=0, sticky=tk.W, pady=(8, 0)
        )

    def _on_rules_frame_configure(self, _event: tk.Event) -> None:
        if self.rules_canvas and self.rules_frame:
            self.rules_canvas.configure(scrollregion=self.rules_canvas.bbox("all"))

    def _on_canvas_configure(self, event: tk.Event) -> None:
        if self.rules_canvas and self.rules_window_id is not None:
            if self.rules_frame:
                self.rules_canvas.itemconfigure(self.rules_window_id, width=max(self.rules_frame.winfo_reqwidth(), 1))
            self.rules_canvas.configure(scrollregion=self.rules_canvas.bbox("all"))

    def _policy_label(self, key: str) -> str:
        labels = {
            "allow_loopback": "Allow loopback",
            "allow_established_related": "Allow established/related",
            "drop_invalid": "Drop invalid packets",
            "allow_icmp": "Allow ICMP/ICMPv6",
            "ipv6_enabled": "Include IPv6",
        }
        return labels[key]

    def _on_mousewheel(self, event: tk.Event) -> None:
        if not self.rules_canvas:
            return

        if not self.rule_rows:
            return

        if not self._rules_scrollable_vertically():
            return

        pointer_x = self.root.winfo_pointerx()
        pointer_y = self.root.winfo_pointery()
        hovered_widget = self.root.winfo_containing(pointer_x, pointer_y)
        if hovered_widget is None:
            return
        if hovered_widget is not self.rules_canvas and not self._is_descendant_of(hovered_widget, self.rules_canvas):
            return

        if getattr(event, "state", 0) & 0x0001:
            if event.num == 5 or getattr(event, "delta", 0) < 0:
                self.rules_canvas.xview_scroll(1, "units")
            elif event.num == 4 or getattr(event, "delta", 0) > 0:
                self.rules_canvas.xview_scroll(-1, "units")
            return
        if event.num == 5 or getattr(event, "delta", 0) < 0:
            self.rules_canvas.yview_scroll(1, "units")
        elif event.num == 4 or getattr(event, "delta", 0) > 0:
            self.rules_canvas.yview_scroll(-1, "units")

    def _is_descendant_of(self, widget: tk.Widget, ancestor: tk.Widget) -> bool:
        current: tk.Widget | None = widget
        while current is not None:
            if current is ancestor:
                return True
            parent_name = current.winfo_parent()
            if not parent_name:
                return False
            try:
                current = self.root.nametowidget(parent_name)
            except tk.TclError:
                return False
        return False

    def _rules_scrollable_vertically(self) -> bool:
        if not self.rules_canvas or not self.rules_frame:
            return False
        self.rules_frame.update_idletasks()
        canvas_height = self.rules_canvas.winfo_height()
        content_height = self.rules_frame.winfo_reqheight()
        return content_height > canvas_height

    def _rebuild_rule_list(self) -> None:
        if not self.rules_frame:
            return

        for child in self.rules_frame.winfo_children():
            child.pack_forget()

        for row in self.rule_rows.values():
            row.pack(fill=tk.X, padx=(4, 0))

        self.rules_frame.update_idletasks()
        if self.rules_canvas:
            self.rules_canvas.configure(scrollregion=self.rules_canvas.bbox("all"))

    def _add_rule(self) -> None:
        row_id = str(uuid.uuid4())
        self.rule_rows[row_id] = RuleRow(self.rules_frame, row_id, on_delete=self._delete_rule)
        self.rule_rows[row_id].set_interface_options(self.available_interfaces)
        self._rebuild_rule_list()
        # After adding, ensure the canvas scrolls to the bottom so the add-button stays visible
        if self.rules_canvas:
            try:
                self.root.after(50, lambda: self.rules_canvas.yview_moveto(1.0))
            except Exception:
                pass

    def _delete_rule(self, row_id: str) -> None:
        if row_id in self.rule_rows:
            self.rule_rows[row_id].destroy()
            del self.rule_rows[row_id]
            self._rebuild_rule_list()

    def _set_output(self, text: str) -> None:
        if self.output_text is None:
            return
        self.output_text.configure(state="normal")
        self.output_text.delete("1.0", tk.END)
        self.output_text.insert("1.0", text)
        self.output_text.configure(state="disabled")

    def _get_output(self) -> str:
        if self.output_text is None:
            return ""
        return self.output_text.get("1.0", tk.END).strip()

    def on_generate_all(self) -> None:
        if not self.rule_rows:
            self.message_var.set("Error: At least one rule required.")
            return

        try:
            backend = validate_backend(self.backend_var.get())
            commands = []

            policy = self._collect_policy(backend)
            if policy is not None:
                commands.append(generate_security_policy(policy))

            rules = [row.collect_and_validate(backend) for row in self.rule_rows.values()]
            commands.extend(generate_command(rule) for rule in rules)

            self._set_output("\n".join(commands))
            self.message_var.set("")
        except ValidationError as exc:
            self.message_var.set(f"Error: {str(exc)}")

    def _collect_policy(self, backend: str) -> SecurityPolicy | None:
        if not any(var.get() for var in self.policy_vars.values()) and self.inbound_policy_var.get() == "deny" and self.outbound_policy_var.get() == "allow":
            return None

        return SecurityPolicy(
            default_deny_inbound=self.inbound_policy_var.get() == "deny",
            default_allow_outbound=self.outbound_policy_var.get() == "allow",
            allow_loopback=self.policy_vars["allow_loopback"].get(),
            allow_established_related=self.policy_vars["allow_established_related"].get(),
            drop_invalid=self.policy_vars["drop_invalid"].get(),
            allow_icmp=self.policy_vars["allow_icmp"].get(),
            ipv6_enabled=self.policy_vars["ipv6_enabled"].get(),
            backend=backend,
        )

    def on_copy(self) -> None:
        command = self._get_output()
        if not command:
            self.message_var.set("Error: Please generate rules first.")
            return

        self.root.clipboard_clear()
        self.root.clipboard_append(command)
        self.message_var.set("✓ Commands copied to clipboard")

    def on_export(self) -> None:
        command = self._get_output()
        if not command:
            self.message_var.set("Error: Please generate rules first.")
            return

        with open("firewall_rules.txt", "a", encoding="utf-8") as handle:
            handle.write("# Generated Firewall Rules\n" + command + "\n\n")
        self.message_var.set("✓ Rules exported to firewall_rules.txt")



def main() -> None:
    root = tk.Tk()
    root.columnconfigure(0, weight=1)
    root.rowconfigure(0, weight=1)

    style = ttk.Style(root)
    if "clam" in style.theme_names():
        style.theme_use("clam")

    app = FirewallGeneratorApp(root)
    app.root.mainloop()


if __name__ == "__main__":
    main()
