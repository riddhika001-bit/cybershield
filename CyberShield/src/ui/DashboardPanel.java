package ui;

import model.LoginEvent;
import service.AuthService;

import javax.swing.BorderFactory;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JProgressBar;
import javax.swing.JSplitPane;
import javax.swing.JTable;
import javax.swing.JTextArea;
import javax.swing.SwingConstants;
import javax.swing.table.DefaultTableModel;
import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.GridLayout;
import java.util.List;

/** Live overview: health score, counters, account status, suspicious IPs and the latest events. */
class DashboardPanel extends JPanel {
    private static final String[] STAT_NAMES = {
            "Total login attempts", "Successful logins", "Failed logins", "Rejected (locked / blocked)",
            "Accounts locked now", "IPs on blocklist", "Threat alerts raised"
    };

    private final AuthService auth;

    private final JLabel scoreLabel = UiUtil.boldLabel("100", 54f);
    private final JLabel statusLabel = UiUtil.boldLabel("SECURE", 18f);
    private final JProgressBar bar = new JProgressBar(0, 100);
    private final JTextArea breakdown = new JTextArea();
    private final JLabel[] statValues = new JLabel[STAT_NAMES.length];

    private final DefaultTableModel accountModel = UiUtil.readOnlyModel(
            "Account", "Status", "Failures (window)", "Risk", "Level", "Times locked");
    private final DefaultTableModel ipModel = UiUtil.readOnlyModel(
            "IP address", "Failures (window)", "Usernames tried", "Risk", "Level", "Status");
    private final DefaultTableModel logModel = UiUtil.readOnlyModel("Time", "Username", "IP address", "Outcome");

    DashboardPanel(AuthService auth) {
        this.auth = auth;
        setLayout(new BorderLayout(10, 10));
        setBorder(BorderFactory.createEmptyBorder(10, 10, 10, 10));

        // ---- top row: health | counters | health breakdown ----
        JPanel top = new JPanel(new GridLayout(1, 3, 10, 0));
        top.add(buildHealthCard());
        top.add(buildStatsCard());
        top.add(buildBreakdownCard());
        add(top, BorderLayout.NORTH);

        // ---- middle: account + IP tables, bottom: live event log ----
        JTable accountTable = UiUtil.table(accountModel);
        UiUtil.badgeColumn(accountTable, 1);
        UiUtil.badgeColumn(accountTable, 4);
        JTable ipTable = UiUtil.table(ipModel);
        UiUtil.badgeColumn(ipTable, 4);
        UiUtil.badgeColumn(ipTable, 5);
        JTable logTable = UiUtil.table(logModel);
        UiUtil.badgeColumn(logTable, 3);

        JPanel tables = new JPanel(new GridLayout(1, 2, 10, 0));
        tables.add(UiUtil.titledTable("Accounts (live risk, falls back to 0 when attacks stop)", accountTable));
        tables.add(UiUtil.titledTable("Suspicious IP addresses", ipTable));

        JSplitPane split = new JSplitPane(JSplitPane.VERTICAL_SPLIT, tables,
                UiUtil.titledTable("Live login events (newest first)", logTable));
        split.setResizeWeight(0.5);
        add(split, BorderLayout.CENTER);

        refresh();
    }

    private JPanel buildHealthCard() {
        scoreLabel.setHorizontalAlignment(SwingConstants.CENTER);
        statusLabel.setHorizontalAlignment(SwingConstants.CENTER);
        bar.setStringPainted(false);
        JPanel center = new JPanel(new GridLayout(2, 1));
        center.add(scoreLabel);
        center.add(statusLabel);
        JPanel card = new JPanel(new BorderLayout(0, 8));
        card.add(center, BorderLayout.CENTER);
        card.add(bar, BorderLayout.SOUTH);
        return UiUtil.titled("Security health score", card);
    }

    private JPanel buildStatsCard() {
        JPanel grid = new JPanel(new GridLayout(STAT_NAMES.length, 2, 6, 4));
        for (int i = 0; i < STAT_NAMES.length; i++) {
            statValues[i] = UiUtil.boldLabel("0", 13f);
            statValues[i].setHorizontalAlignment(SwingConstants.RIGHT);
            grid.add(new JLabel(STAT_NAMES[i]));
            grid.add(statValues[i]);
        }
        return UiUtil.titled("Statistics", grid);
    }

    private JPanel buildBreakdownCard() {
        breakdown.setEditable(false);
        breakdown.setOpaque(false);
        breakdown.setBorder(BorderFactory.createEmptyBorder(2, 6, 2, 6));
        return UiUtil.titled("Why this score?", breakdown);
    }

    /** Called after every change and once per second (so risk decay and lock countdowns are visible). */
    void refresh() {
        long now = System.currentTimeMillis();

        AuthService.HealthReport h = auth.health(now);
        Color c = UiUtil.scoreColor(h.score());
        scoreLabel.setText(String.valueOf(h.score()));
        scoreLabel.setForeground(c);
        statusLabel.setText(h.label());
        statusLabel.setForeground(c);
        bar.setValue(h.score());
        bar.setForeground(c);
        breakdown.setText(String.join("\n", h.lines()) + "\n= " + h.score());

        AuthService.Stats s = auth.stats(now);
        int[] values = {s.attempts(), s.successes(), s.failures(), s.rejected(),
                s.lockedNow(), s.blockedIps(), s.alerts()};
        for (int i = 0; i < values.length; i++) statValues[i].setText(String.valueOf(values[i]));

        accountModel.setRowCount(0);
        for (AuthService.AccountStatus a : auth.accountStatuses(now)) {
            String status = a.locked() ? "LOCKED (" + (a.remainingMs() + 999) / 1000 + "s)" : "ACTIVE";
            accountModel.addRow(new Object[]{a.username(), status, a.failures(), a.risk(), a.level().name(), a.timesLocked()});
        }

        ipModel.setRowCount(0);
        for (AuthService.IpStatus ip : auth.ipStatuses(now)) {
            ipModel.addRow(new Object[]{ip.ip(), ip.failures(), ip.distinctUsers(), ip.risk(),
                    ip.level().name(), ip.blocked() ? "BLOCKED" : "ACTIVE"});
        }

        logModel.setRowCount(0);
        List<LoginEvent> events = auth.getEventLog();
        for (int i = events.size() - 1, shown = 0; i >= 0 && shown < 100; i--, shown++) {
            LoginEvent e = events.get(i);
            logModel.addRow(new Object[]{e.timeText(), e.getUsername(), e.getIp(), e.getOutcome().name()});
        }
    }
}
