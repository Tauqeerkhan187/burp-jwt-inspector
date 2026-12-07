package com.tk.jwtinspector.ui;

import javax.swing.JLabel;
import javax.swing.JTextArea;
import java.awt.Color;

/**
 * Author: TK
 * Date: 07-12-2026
 * Purpose: A status line for the dialogs that wraps long messages over several
 * lines instead of cutting them off with "...". Read-only but selectable, so
 * the numbers in a verdict can be copied into a report.
 */

final class StatusArea extends JTextArea {

    StatusArea() {
        super(" ");
        setEditable(false);
        setLineWrap(true);
        setWrapStyleWord(true);
        setOpaque(false);
        setBorder(null);
        setFont(new JLabel().getFont()); // look like a label, not a monospaced text box.

    }

    void show(String text, Color color) {
        setText(text);
        setForeground(color);
        setCaretPosition(0);

    }
}
