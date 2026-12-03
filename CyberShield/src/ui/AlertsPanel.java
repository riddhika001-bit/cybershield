package ui;

import model.ThreatAlert;
import service.AuthService;

import javax.swing.BorderFactory;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JSplitPane;
import javax.swing.JTable;
import javax.swing.JTextArea;
import javax.swing.table.DefaultTableModel;
import java.awt.BorderLayout;
import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.List;

/** Explainable threat detection: select an alert to see WHY it was raised, the evidence and the response. */
class AlertsPanel extends JPanel {
    private static final DateTimeFormatter TIME = DateTimeFormatter.ofPattern("HH:mm:ss").withZone(ZoneId.systemDefault());

    private final AuthService auth;
    private final DefaultTableModel model = UiUtil.readOnlyModel("Time", "Level", "Threat", "Subject", "Risk", "Automatic action");
    private final JTable table = UiUtil.table(model);
    private final JTextArea details = new JTextArea();
    private List<ThreatAlert> shown = new ArrayList<>();

    AlertsPanel(AuthService auth) {
        this.auth = auth;
        setLayout(new BorderLayout());
        setBorder(BorderFactory.createEmptyBorder(10, 10, 10, 10));

        UiUtil.badgeColumn(table, 1);
        UiUtil.widths(table, 80, 90, 230, 140, 50, 380);
        details.setEditable(false);
        details.setLineWrap(true);
        details.setWrapStyleWord(true);
        details.setBorder(BorderFactory.createEmptyBorder(6, 8, 6, 8));
        details.setText("Select an alert above to see the full explanation.");

        table.getSelectionModel().addListSelectionListener(e -> {
            if (!e.getValueIsAdjusting()) showDetails();
        });

        JSplitPane split = new JSplitPane(JSplitPane.VERTICAL_SPLIT,
                UiUtil.titledTable("Threat alerts (newest first)", table),
                UiUtil.titled("Explanation and evidence", new JScrollPane(details)));
        split.setResizeWeight(0.5);
        add(split, BorderLayout.CENTER);
    }

    void refresh() {
        int selected = table.getSelectedRow();
        shown = auth.getAlerts();
        model.setRowCount(0);
        for (int i = shown.size() - 1; i >= 0; i--) {
            ThreatAlert a = shown.get(i);
            model.addRow(new Object[]{TIME.format(Instant.ofEpochMilli(a.getTimestamp())), a.getLevel().name(),
                    a.getType().getLabel(), a.getSubject(), a.getRiskScore(), a.getAction()});
        }
        if (selected >= 0 && selected < model.getRowCount()) {
            table.setRowSelectionInterval(selected, selected);
        } else if (model.getRowCount() == 0) {
            details.setText("No alerts yet. Run an attack from the Attack Simulation tab.");
        }
    }

    private void showDetails() {
        int row = table.getSelectedRow();
        if (row < 0 || row >= shown.size()) return;
        ThreatAlert a = shown.get(shown.size() - 1 - row);
        StringBuilder sb = new StringBuilder();
        sb.append(a.getType().getLabel()).append("  [").append(a.getLevel()).append(", risk ")
                .append(a.getRiskScore()).append("/100]\n");
        sb.append("Subject: ").append(a.getSubject()).append("\n\n");
        sb.append("WHY IT WAS FLAGGED\n").append(a.getExplanation()).append("\n\n");
        sb.append("AUTOMATIC RESPONSE\n").append(a.getAction()).append("\n\n");
        sb.append("EVIDENCE (events inside the sliding window)\n");
        for (String line : a.getEvidence()) sb.append("  ").append(line).append('\n');
        details.setText(sb.toString());
        details.setCaretPosition(0);
    }
}
