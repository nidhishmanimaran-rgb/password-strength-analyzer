"""Simple Tkinter GUI for the Password Strength Analyzer.

Run: python gui.py

This GUI provides a colorful animated background and allows users to verify
password strength and get stronger password suggestions.
"""
from __future__ import annotations

import random
import tkinter as tk
from tkinter import ttk, messagebox

from analyzer import score_password, suggest_alternatives


class PasswordGUI(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("Password Strength Verifier")
        self.geometry("700x460")
        self.configure(bg="#0b1220")

        self.canvas = tk.Canvas(self, bg="#08101f", highlightthickness=0)
        self.canvas.pack(fill=tk.BOTH, expand=True)

        self.card = ttk.Frame(self.canvas, padding=14, style="Card.TFrame")
        self.card_window = self.canvas.create_window(32, 24, anchor="nw", window=self.card, width=632)

        ttk.Label(self.card, text="Enter your password:", font=("Segoe UI", 11, "bold")).grid(row=0, column=0, sticky=tk.W)
        self.pw_var = tk.StringVar()
        self.pw_entry = ttk.Entry(self.card, textvariable=self.pw_var, show="*")
        self.pw_entry.grid(row=1, column=0, sticky=tk.EW, pady=(6, 12))

        self.show_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(self.card, text="Show password", variable=self.show_var, command=self.toggle_show).grid(row=2, column=0, sticky=tk.W)

        btn_frame = ttk.Frame(self.card)
        btn_frame.grid(row=3, column=0, sticky=tk.W, pady=(12, 12))
        ttk.Button(btn_frame, text="Verify", command=self.verify).pack(side=tk.LEFT, padx=(0, 8))
        ttk.Button(btn_frame, text="Suggest", command=self.suggest).pack(side=tk.LEFT, padx=(0, 8))
        ttk.Button(btn_frame, text="Clear", command=self.clear_text).pack(side=tk.LEFT)

        self.result = tk.Text(self.card, height=12, wrap=tk.WORD, bg="#111b2e", fg="#ecf0ff", bd=0, relief=tk.FLAT)
        self.result.grid(row=4, column=0, sticky=tk.EW, pady=(10, 0))
        self.result.insert(tk.END, "Enter a password and click Verify to see strength feedback.\n")
        self.result.config(state=tk.DISABLED)

        self.card.columnconfigure(0, weight=1)

        self.shapes = []
        self._create_shapes(20)
        self.after(35, self._animate)

        self.style_widgets()
        self.bind("<Configure>", self._on_resize)

    def style_widgets(self):
        style = ttk.Style(self)
        style.theme_use("clam")
        style.configure("Card.TFrame", background="#12223f")
        style.configure("TLabel", background="#12223f", foreground="#f4f7ff")
        style.configure("TCheckbutton", background="#12223f", foreground="#f4f7ff")
        style.configure("TButton", padding=6)

    def toggle_show(self):
        self.pw_entry.config(show="" if self.show_var.get() else "*")

    def verify(self):
        pw = self.pw_var.get().strip()
        if not pw:
            messagebox.showwarning("Input required", "Please enter a password to verify.")
            return

        res = score_password(pw)
        lines = [
            f"Strength: {res['label'].upper()}  |  Score: {res['score']}/100",
            f"Length: {res['length']}  |  Classes: {res['variety_classes']}  |  Entropy: {res['entropy_bits']} bits",
        ]
        if res["reasons"]:
            lines.append("\nSuggestions:")
            lines.extend(f" - {reason}" for reason in res["reasons"])

        lines.append("\nTry these stronger ideas:")
        lines.extend(f" - {s}" for s in suggest_alternatives(pw))

        self._set_result_text("\n".join(lines))

    def suggest(self):
        pw = self.pw_var.get().strip()
        if not pw:
            messagebox.showwarning("Input required", "Please enter some text to guide the suggestion.")
            return
        suggestions = suggest_alternatives(pw, count=5)
        self._set_result_text("Suggested passwords:\n" + "\n".join(f" - {s}" for s in suggestions))

    def clear_text(self):
        self.pw_var.set("")
        self._set_result_text("Enter a password and click Verify to see strength feedback.\n")

    def _set_result_text(self, text: str):
        self.result.config(state=tk.NORMAL)
        self.result.delete("1.0", tk.END)
        self.result.insert(tk.END, text)
        self.result.config(state=tk.DISABLED)

    def _create_shapes(self, count: int = 16):
        width = self.winfo_width() or 700
        height = self.winfo_height() or 460
        for _ in range(count):
            radius = random.randint(14, 32)
            shape = {
                "x": random.uniform(0, width),
                "y": random.uniform(0, height),
                "vx": random.uniform(-1.1, 1.1),
                "vy": random.uniform(-0.6, 0.6),
                "r": radius,
                "color": random.choice(["#ff7b72", "#ffd46a", "#6bd7b5", "#5da9ff", "#c27cff"]),
            }
            self.shapes.append(shape)

    def _animate(self):
        width = self.winfo_width()
        height = self.winfo_height()
        self.canvas.delete("bg")
        self.canvas.create_rectangle(0, 0, width, height, fill="#08101f", outline="", tags=("bg",))

        for shape in self.shapes:
            shape["x"] += shape["vx"]
            shape["y"] += shape["vy"]
            if shape["x"] < -shape["r"]:
                shape["x"] = width + shape["r"]
            elif shape["x"] > width + shape["r"]:
                shape["x"] = -shape["r"]
            if shape["y"] < -shape["r"]:
                shape["y"] = height + shape["r"]
            elif shape["y"] > height + shape["r"]:
                shape["y"] = -shape["r"]

            self.canvas.create_oval(
                shape["x"] - shape["r"],
                shape["y"] - shape["r"],
                shape["x"] + shape["r"],
                shape["y"] + shape["r"],
                fill=shape["color"],
                outline="",
                stipple="gray50",
                tags=("bg",),
            )
            self.canvas.create_oval(
                shape["x"] - shape["r"] * 0.6,
                shape["y"] - shape["r"] * 0.6,
                shape["x"] + shape["r"] * 0.6,
                shape["y"] + shape["r"] * 0.6,
                fill=shape["color"],
                outline="",
                tags=("bg",),
            )

        self.canvas.coords(self.card_window, 30, 24)
        self.after(40, self._animate)

    def _on_resize(self, event: tk.Event) -> None:
        if event.widget is not self:
            return
        new_width = max(event.width - 64, 360)
        self.canvas.itemconfigure(self.card_window, width=new_width)
        self.canvas.coords(self.card_window, 32, 24)


if __name__ == "__main__":
    app = PasswordGUI()
    app.mainloop()
