package com.tk.jwtinspector.ui;

import com.tk.jwtinspector.detection.RequestBudget;

import javax.swing.JCheckBox;
import javax.swing.JOptionPane;
import java.awt.Component;

/**
 * Author: TK
 * Date: 26-12-2026
 * Purpose: The gate in front of every request the extension sends on its own
 * (Verify, key recovery, JWKS fetch). It refuses when the host's request budget
 * has no room, and asks before the first requests to a host, because they carry
 * the real token: a live credential.
 */

final class RequestGuard {

    /** What has to happen before requests may go to a host. */
    enum Decision { SEND, ASK, OVER_BUDGET }

    private RequestGuard() {  }

    static Decision decide(RequestBudget budget, String host, int requests) {
        if (budget.remaining(host) < requests) {
            return Decision.OVER_BUDGET;
        }
        return budget.isConfirmed(host) ? Decision.SEND : Decision.ASK;
    }

     /**
     * Checks the budget and asks if needed. True if the requests may be sent; takes
     * nothing from the budget, so a caller that sends in batches takes each batch itself.
     */
    static boolean ask(Component parent, RequestBudget budget, String host, int requests, String what) {
        switch (decide(budget, host, requests)) {
            case SEND -> {
                return true;
            }
            
            case OVER_BUDGET -> {
                explainOverBudget(parent, budget, host, requests, what);
                return false;
            }

            default -> {
                JCheckBox dontAsk = new JCheckBox("Don't ask again for this host (until clear)");
                Object[] message = {
                        what + " sends " + plural(requests) + " to " + host + ".",
                        "They carry the real token, a live credential. Only send them to a site you're allowed to test.",
                        "Budget: " + budget.remaining(host) + " of " + budget.limit() + " requests left for this host.",
                        dontAsk
                };
                int answer = JOptionPane.showConfirmDialog(parent, message, "Send requests?", 
                        JOptionPane.OK_CANCEL_OPTION, JOptionPane.QUESTION_MESSAGE);
                if (answer != JOptionPane.OK_OPTION) {
                    return false;
                }
                if (dontAsk.isSelected()) {
                    budget.confirm(host);
                }
                return true;
            }
        }
    }

    /** ask(), then takes the requests from the budget: for callers that send them all at once. */
    static boolean allow(Component parent, RequestBudget budget, String host, int requests, String what) {
        return ask(parent, budget, host, requests, what) && budget.tryTake(host, requests);
    }

    /**
     * Takes the requests from the budget without asking: for requests that carry no
     * token (fetching a public JWKS). Says so if the budget has no room.
     */
    static boolean take(Component parent, RequestBudget budget, String host, int requests, String what) {
        if (budget.tryTake(host, requests)) {
            return true;
        }
        explainOverBudget(parent, budget, host, requests, what);
        return false;
    }

    private static void explainOverBudget(Component parent, RequestBudget budget, String host,
                                          int requests, String what) {
        JOptionPane.showMessageDialog(parent,
                what + " needs " + plural(requests) + " to " + host + ", but only "
                        + budget.remaining(host) + " of the " + budget.limit()
                        + " allowed per host are left. Clear the token list to reset the budget.",
                "Request budget used up", JOptionPane.WARNING_MESSAGE);
    }

    static String plural(int requests) {
        return requests + (requests == 1 ? " request" : " requests");
    }

}
