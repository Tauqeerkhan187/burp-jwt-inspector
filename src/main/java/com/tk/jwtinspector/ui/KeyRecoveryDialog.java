package com.tk.jwtinspector.ui;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.requests.HttpRequest;
import com.tk.jwtinspector.detection.DetectedToken;
import com.tk.jwtinspector.detection.RequestBudget;
import com.tk.jwtinspector.detection.TokenStore;
import com.tk.jwtinspector.detection.analysis.forge.ForgedToken;
import com.tk.jwtinspector.detection.analysis.forge.TokenForger;
import com.tk.jwtinspector.detection.analysis.jwks.Sig2nSupport;
import com.tk.jwtinspector.detection.analysis.verify.ForgeVerifier;
import com.tk.jwtinspector.detection.analysis.verify.VerificationResult.Verdict;
import com.tk.jwtinspector.detection.analysis.verify.VerificationResult;


import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JDialog;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTextArea;
import javax.swing.SwingWorker;
import javax.swing.Timer;
import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.Toolkit;
import java.awt.Window;
import java.awt.datatransfer.StringSelection;
import java.util.List;
import java.util.function.Consumer;
import java.util.Objects;

/**
 * Author: TK
 * Date: 26-11-2026
 * Purpose: Recovers the server's RSA public key when no JWKS is exposed.
 * Builds the sig2n command from two captured tokens signed by the same key,
 * takes the tool's output, and uses the verification oracle to find which
 * candidate key the server actually uses.
 */

class KeyRecoveryDialog extends JDialog {

    private static final Color GREEN = new Color(0x1A, 0x86, 0x1A);
    private static final Color RED = new Color(0xC0, 0x10, 0x10);
    private static final Color BLUE = new Color(0x40, 0x60, 0x80);

    private final DetectedToken token;
    private final MontoyaApi api;
    private final Consumer<String> onKeyFound;
	private final TokenStore store;
    private final TokenForger forger = new TokenForger();

    private final JTextArea outputArea = new JTextArea(8, 60);
    private final JButton findButton = new JButton("Find the working key");
    private final StatusArea statusArea = new StatusArea();
    private SwingWorker<Integer, String> search;    // The running key search, so closing the dialog can stop it.

    KeyRecoveryDialog(Window parent, DetectedToken token, TokenStore store,
                      MontoyaApi api, Consumer<String> onKeyFound) {
        super(parent, "Recover public key with sig2n", ModalityType.APPLICATION_MODAL);
        this.token = token;
        this.api = api;
        this.onKeyFound = onKeyFound;
        this.store = store;
        buildUI(store);
        // The X disposes the dialog too (a JDialog only hides by default), so it also stops a search.
        setDefaultCloseOperation(DISPOSE_ON_CLOSE);
        pack();
        setSize(Math.max(760, getWidth()), getHeight());
        setLocationRelativeTo(parent);
    }

    private void buildUI(TokenStore store) {
        // Tokens from another host come from another signer, whatever their headers say.
        String host = hostOf(token);
        List<String> captured = store.snapshot().stream()
                .filter(t -> Objects.equals(hostOf(t), host))
                .map(DetectedToken::rawToken)
                .toList();

        String partner = Sig2nSupport.partnerFor(token.rawToken(), captured);

        // Step 1: the command
        JTextArea command = monospaceReadOnly(partner != null
                ? Sig2nSupport.dockerCommand(token.rawToken(), partner)
                : "Only one token signed by this key has been captured. Log out and log in again "
                  + "through Burp's proxy to capture a second one, then reopen this dialog.");
        JScrollPane commandScroll = new JScrollPane(command);
        commandScroll.setPreferredSize(new Dimension(700, 90));

        JButton copyButton = new JButton("Copy command");
        copyButton.setEnabled(partner != null);
        copyButton.addActionListener(e -> {
            Toolkit.getDefaultToolkit().getSystemClipboard()
                    .setContents(new StringSelection(command.getText()), null);
            copyButton.setText("Copied!");
            Timer t = new Timer(1500, ev -> copyButton.setText("Copy command"));
            t.setRepeats(false);
            t.start();
        });

        JPanel step1 = new JPanel(new BorderLayout(0, 6));
        step1.add(new JLabel("1. Run this in a terminal (needs Docker; add sudo in front if Docker "
                + "needs root on your machine):"), BorderLayout.NORTH);
        step1.add(commandScroll, BorderLayout.CENTER);
        
        // The command carries two real tokens: say so where people copy it.
        JLabel liveTokens = new JLabel("Contains two live tokens, which end up in your shell history. "
                + "Use a test account.");
        liveTokens.setFont(liveTokens.getFont().deriveFont(Font.ITALIC));
        JPanel copyRow = new JPanel(new BorderLayout(8, 0));
        copyRow.add(liveTokens, BorderLayout.CENTER);
        copyRow.add(copyButton, BorderLayout.EAST);
        step1.add(copyRow, BorderLayout.SOUTH);

        // Step 2: paste the output
        outputArea.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
        outputArea.setLineWrap(true);
        JPanel step2 = new JPanel(new BorderLayout(0, 6));
        step2.add(new JLabel("2. Paste the tool's complete output, then find the key the server uses:"),
                BorderLayout.NORTH);
        step2.add(new JScrollPane(outputArea), BorderLayout.CENTER);

        // Bottom: status + buttons

        // The page to replay is looked up when Find is clicked, so browsing to
        // My account while this dialog is open is picked up.
            findButton.addActionListener(e -> onFind());
        HttpRequest replay = store.replayRequestFor(token);
        if (replay == null) {
            setStatus(TokenSubstitution.NO_BASELINE, RED);
        } 
		else {
				setStatus("Candidates will be tested on " + replay.method() + " " + replay.url(), BLUE);
        }

        JButton closeButton = new JButton("Close");
        closeButton.addActionListener(e -> dispose());
        JPanel buttons = new JPanel(new FlowLayout(FlowLayout.RIGHT, 8, 0));
        buttons.add(findButton);
        buttons.add(closeButton);

        JPanel bottom = new JPanel(new BorderLayout(0, 6));
        bottom.add(statusArea, BorderLayout.NORTH);
        bottom.add(buttons, BorderLayout.SOUTH);

        JPanel root = new JPanel(new BorderLayout(0, 12));
        root.setBorder(BorderFactory.createEmptyBorder(16, 16, 16, 16));
        root.add(step1, BorderLayout.NORTH);
        root.add(step2, BorderLayout.CENTER);
        root.add(bottom, BorderLayout.SOUTH);
        setContentPane(root);
    }

    /** Tries each candidate key with the oracle; the first ACCEPTED one wins. */
    private void onFind() {
        List<String> pems = Sig2nSupport.candidatePems(outputArea.getText());
        if (pems.isEmpty()) {
            setStatus("No X.509 keys found in the pasted text. Paste the tool's complete output.", RED);
            return;
        }

        HttpRequest original = store.replayRequestFor(token);   // read now, not when the dialog opened
        if (original == null) {
            setStatus(TokenSubstitution.NO_BASELINE, RED);
            return;
        }

        // Every candidate token goes where this control token goes, so checking it covers them all.
        HttpRequest control = TokenSubstitution.withForgedToken(token, original,
                TokenForger.withBrokenSignature(token.rawToken()));
        String problem = TokenSubstitution.whyNotVerifiable(token.rawToken(), original, control);
        if (problem != null) {
            setStatus(problem, RED);
            return;
        }

        // One check (REQUESTS_PER_CHECK requests) per candidate. Asked once for all of them; each
        // candidate takes its share of the budget only when it's tested, so an early ACCEPTED
        // leaves the rest unused. 
        String host = original.httpService().host();
        RequestBudget budget = store.requestBudget();
        String what = "Key recovery (" + pems.size() + (pems.size() == 1 ? " candidate" : " candidates")
                + " \u00d7 " + ForgeVerifier.REQUESTS_PER_CHECK + ")";
        if (!RequestGuard.ask(this, budget, host, ForgeVerifier.REQUESTS_PER_CHECK * pems.size(), what)) {
            setStatus("Nothing was sent.", BLUE);
            return;
        }

        ForgeVerifier verifier = new ForgeVerifier(api);
        findButton.setEnabled(false);

        search = new SwingWorker<Integer, String>() {
            private VerificationResult last;   // the last check, used to explain a failure
            private int stoppedAt = -1;

            @Override
            protected Integer doInBackground() {
                for (int i = 0; i < pems.size(); i++) {
                    if (isCancelled()) {
                        return -1;  // the dialog was closed: send nothing more
                    }
                    publish("Testing candidate " + (i + 1) + " of " + pems.size() + "...");
                    ForgedToken forged = forger.forgeAlgConfusion(token.rawToken(), pems.get(i), null);
                    if (!forged.success()) {
                        continue;
                    }
                    if (!budget.tryTake(host, ForgeVerifier.REQUESTS_PER_CHECK)) {
                        stoppedAt = i;   // something else used the budget since we asked
                        return -1;
                    }
                    
                    HttpRequest attack = TokenSubstitution.withForgedToken(token, original, forged.forgedToken());
                    last = verifier.verify(original, control, attack);
                    if (last.verdict() == Verdict.ACCEPTED) {
                        return i;
                    }
                    if (!last.baselineUsable()) {
                        return -1;   // this page can't tell good tokens from bad, so testing more is pointless
                    }
                }
                return -1;
            }

            @Override
            protected void process(List<String> progress) {
                setStatus(progress.get(progress.size() - 1), BLUE);
            }

            @Override
            protected void done() {
                if (isCancelled()) {
                    return;      // closed: no status, and no key put into the forge dialog
                }
                findButton.setEnabled(true);
                try {
                    int found = get();   // get() first: it makes `last` safe to read here
                    if (stoppedAt >= 0) {
                         setStatus("Stopped before candidate " + (stoppedAt + 1) + " of " + pems.size()
                                + ": the request budget for " + host + " is used up. Clear the token list to reset it.", RED);
                    }
                    else if (found >= 0) {
                        onKeyFound.accept(pems.get(found));
                        setStatus("Candidate " + (found + 1) + " of " + pems.size()
                                + " was ACCEPTED. Its key is now in the alg-confusion tab.", GREEN);
                    } else if (last != null && !last.baselineUsable()) {
                        setStatus("Couldn't test the candidates: " + last.detail(), RED);
                    } else if (last != null) {
                        setStatus("None of the " + pems.size() + " candidates was accepted. Last check: "
                                + last.detail(), RED);
                    } else {
                        setStatus("None of the candidates could be turned into a forged token.", RED);
                    }
                } catch (Exception ex) {
                    setStatus("Failed: " + ex.getMessage(), RED);
                }
            }
        };
        search.execute();
    }

    /**
     * Closing the dialog stops a running search before its next candidate. cancel(false)
     * doesn't interrupt the check already being sent: cutting Burp's request off midway
     * helps nothing, and it's at most REQUESTS_PER_CHECK more requests, already counted.
     */
    @Override
    public void dispose() {
        if (search != null) {
            search.cancel(false);
        }
        super.dispose();
    }

    private void setStatus(String text, Color color) {
        statusArea.show(text, color);
    }

    private static JTextArea monospaceReadOnly(String text) {
        JTextArea area = new JTextArea(text);
        area.setEditable(false);
        area.setLineWrap(true);
        area.setWrapStyleWord(false);
        area.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
        return area;
    }

    private static String hostOf(DetectedToken t) {
        return t.originalRequest() == null ? null : t.originalRequest().httpService().host();

    }
}
