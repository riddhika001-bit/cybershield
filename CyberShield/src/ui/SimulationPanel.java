package ui;

import model.LoginResult;
import model.ThreatAlert;
import service.AuthService;
import simulation.AttackSimulator;
import simulation.AttackSimulator.Attempt;
import simulation.AttackSimulator.Scenario;

import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JComboBox;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JProgressBar;
import javax.swing.JSlider;
import javax.swing.JTable;
import javax.swing.Timer;
import javax.swing.table.DefaultTableModel;
import java.awt.BorderLayout;
import java.awt.FlowLayout;
import java.util.List;

/** Attack Simulation mode: pick a scripted attack and watch the engine defend, attempt by attempt. */
class SimulationPanel extends JPanel {
    private final AuthService auth;
    private final AttackSimulator simulator = new AttackSimulator();

    private final JComboBox<Scenario> scenarioBox = new JComboBox<>(Scenario.values());
    private final JSlider speed = new JSlider(100, 1500, 400);
    private final JButton startBtn = new JButton("Start attack");
    private final JButton stopBtn = new JButton("Stop");
    private final JProgressBar progress = new JProgressBar();
    private final JLabel statusLabel = new JLabel("Choose a scenario and press Start.");
    private final DefaultTableModel model = UiUtil.readOnlyModel(
            "#", "Username", "Source IP", "Outcome", "Risk", "Detection / action");

    private Timer timer;
    private List<Attempt> queue;
    private int index;

    SimulationPanel(AuthService auth) {
        this.auth = auth;
        setLayout(new BorderLayout(10, 10));
        setBorder(BorderFactory.createEmptyBorder(10, 10, 10, 10));

        JPanel controls = new JPanel(new FlowLayout(FlowLayout.LEFT, 10, 4));
        controls.add(new JLabel("Scenario:"));
        controls.add(scenarioBox);
        controls.add(new JLabel("Delay between attempts (ms):"));
        speed.setMajorTickSpacing(700);
        speed.setPaintLabels(true);
        controls.add(speed);
        controls.add(startBtn);
        controls.add(stopBtn);
        stopBtn.setEnabled(false);

        JPanel north = new JPanel(new BorderLayout(0, 6));
        north.add(controls, BorderLayout.NORTH);
        JPanel info = new JPanel(new BorderLayout(10, 0));
        info.add(statusLabel, BorderLayout.WEST);
        info.add(progress, BorderLayout.CENTER);
        north.add(info, BorderLayout.SOUTH);
        add(north, BorderLayout.NORTH);

        JTable table = UiUtil.table(model);
        UiUtil.badgeColumn(table, 3);
        UiUtil.widths(table, 40, 90, 120, 120, 50, 600);
        add(UiUtil.titledTable("Attack log", table), BorderLayout.CENTER);

        startBtn.addActionListener(e -> start());
        stopBtn.addActionListener(e -> stop("Stopped by user."));
        speed.addChangeListener(e -> {
            if (timer != null) timer.setDelay(speed.getValue());
        });
    }

    private void start() {
        if (timer != null) timer.stop();
        queue = simulator.buildScenario((Scenario) scenarioBox.getSelectedItem());
        index = 0;
        model.setRowCount(0);
        progress.setMaximum(queue.size());
        progress.setValue(0);
        startBtn.setEnabled(false);
        stopBtn.setEnabled(true);
        scenarioBox.setEnabled(false);
        statusLabel.setText("Attack running...");

        timer = new Timer(speed.getValue(), e -> step());
        timer.setInitialDelay(0);
        timer.start();
    }

    private void step() {
        if (index >= queue.size()) {
            stop("Attack finished. See the Alerts and Replay tabs for the full story.");
            return;
        }
        Attempt a = queue.get(index++);
        LoginResult r = auth.attemptLogin(a.username(), a.password(), a.ip(), System.currentTimeMillis());

        StringBuilder note = new StringBuilder();
        for (ThreatAlert alert : r.getAlerts()) {
            if (note.length() > 0) note.append("  |  ");
            note.append("[").append(alert.getLevel()).append("] ").append(alert.getType().getLabel())
                    .append(" -> ").append(alert.getAction());
        }
        model.addRow(new Object[]{index, a.username(), a.ip(), r.getEvent().getOutcome().name(),
                r.getRisk(), note.toString()});
        progress.setValue(index);

        if (index >= queue.size()) {
            stop("Attack finished. See the Alerts and Replay tabs for the full story.");
        }
    }

    private void stop(String message) {
        if (timer != null) timer.stop();
        startBtn.setEnabled(true);
        stopBtn.setEnabled(false);
        scenarioBox.setEnabled(true);
        statusLabel.setText(message);
    }
}
