package com.tk.jwtinspector.ui;

import com.tk.jwtinspector.detection.DetectedToken;
import com.tk.jwtinspector.detection.TokenStore;
import com.tk.jwtinspector.report.HtmlReport;
import com.tk.jwtinspector.report.ReportEntry;

import javax.swing.BorderFactory;
import javax.swing.BoxLayout;
import javax.swing.JCheckBox;
import javax.swing.JFileChooser;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.filechooser.FileNameExtensionFilter;
import java.awt.Color;
import java.awt.Component;
import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * Author: TK
 * Date: 19-12-2026
 * Purpose: The "Export report" button's work: collects every token's findings
 * and cracked secret from the store, asks where to save (with a tick box for
 * full tokens and secrets, off by default), and writes the HTML report.
 */

public final class ReportExporter {

    private static final DateTimeFormatter FILE_TIME = DateTimeFormatter.ofPattern("yyyy-MM-dd-HHmm");

    private ReportExporter() {  }

    public static void export(Component parent, TokenStore store) {
        List<ReportEntry> entries = entriesFrom(store);
        if (entries.stream().allMatch(e -> e.findings().isEmpty())) {
            JOptionPane.showMessageDialog(parent, "No tokens with findings to report yet.",
                    "Export report", JOptionPane.INFORMATION_MESSAGE);
            return;
        }

        JCheckBox includeSecrets = new JCheckBox("Include full tokens and secrets");
        JLabel note = new JLabel("Off: tokens shortened, secrets hidden.");
        note.setForeground(Color.GRAY);
        JPanel options = new JPanel();
        options.setLayout(new BoxLayout(options, BoxLayout.Y_AXIS));
        options.setBorder(BorderFactory.createEmptyBorder(0, 8, 0, 0));
        options.add(includeSecrets);
        options.add(note);

        JFileChooser chooser = new JFileChooser();
        chooser.setDialogTitle("Export JWT Inspector report");
        chooser.setFileFilter(new FileNameExtensionFilter("HTML report (*.html)", "html"));
        chooser.setSelectedFile(new File(defaultFileName(LocalDateTime.now())));
        chooser.setAccessory(options);
        if (chooser.showSaveDialog(parent) != JFileChooser.APPROVE_OPTION) {
            return;
        }

        File file = withHtmlExtension(chooser.getSelectedFile());
        if (file.exists() && JOptionPane.showConfirmDialog(parent,
                file.getName() + " already exists. Replace it?", "Export report",
                    JOptionPane.YES_NO_OPTION, JOptionPane.WARNING_MESSAGE) != JOptionPane.YES_OPTION) {
            return;
        }

        String html = HtmlReport.build(entries, includeSecrets.isSelected(), Instant.now());
        try {
            writeReport(file.toPath(), html);
            JOptionPane.showMessageDialog(parent, "Report saved to " + file.getAbsolutePath(), "Export report", JOptionPane.INFORMATION_MESSAGE);
        }
        catch (IOException | SecurityException e) {
            JOptionPane.showMessageDialog(parent, "Could not save the report: " + e.getMessage(), "Export report", JOptionPane.ERROR_MESSAGE);
        }

    }

    /**
     * Writes the report so only you can read it (rw------- where the file system supports
     * it): it holds decoded claims, and with the tick box, live tokens and secrets. It goes
     * to a temporary file next to the target first, then replaces the target in one step,
     * so a failed write never leaves half a report behind.
     */
    static void writeReport(Path target, String html) throws IOException {
        Path dir = target.toAbsolutePath().getParent();
        boolean posix = Files.getFileStore(dir).supportsFileAttributeView(PosixFileAttributeView.class);
        Path temp = posix
                ? Files.createTempFile(dir, ".jwt-report-", ".tmp",
                        PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")))
                : Files.createTempFile(dir, ".jwt-report-", ".tmp");
        try {
            Files.writeString(temp, html, StandardCharsets.UTF_8);
            try {
                Files.move(temp, target, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
            } catch (AtomicMoveNotSupportedException e) {
                Files.move(temp, target, StandardCopyOption.REPLACE_EXISTING);
            }
        } finally {
            Files.deleteIfExists(temp);
        }
    }

    /** One entry per token in the store, with its findings and cracked secret. */
    static List<ReportEntry> entriesFrom(TokenStore store) {
        List<ReportEntry> entries = new ArrayList<>();
        for (DetectedToken token : store.snapshot()) {
            String raw = token.rawToken();
            entries.add(new ReportEntry(raw, token.httpMethod(), token.url(), sourceLabel(token),
                    store.findingsFor(raw), store.crackedSecretFor(raw)));
        }
        return entries;
    }

    /** "Request header: Authorization", "Response body", "Request parameter: URL", ... */
    static String sourceLabel(DetectedToken token) {
        String where = switch (token.source()) {
            case REQUEST_HEADER -> "Request header";
            case REQUEST_BODY -> "Request body";
            case REQUEST_PARAM -> "Request parameter";
            case RESPONSE_HEADER -> "Response header";
            case RESPONSE_BODY -> "Response body";
        };
        String detail = token.sourceDetail();
        if (detail == null || detail.isBlank() || detail.equalsIgnoreCase("Body")) {
            return where;
        }
        return where + ": " + detail;
    }

    static String defaultFileName(LocalDateTime now) {
        return "jwt-inspector-report-" + FILE_TIME.format(now) + ".html";
    }

    static File withHtmlExtension(File file) {
        String name = file.getName().toLowerCase(Locale.ROOT);
        if (name.endsWith(".html") || name.endsWith(".htm")) {
            return file;
        }
        return new File(file.getParentFile(), file.getName() + ".html");
    }
}
