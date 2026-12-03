package ui;

import model.TimelineEntry;
import service.AuthService;

import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JComboBox;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JSlider;
import javax.swing.JTable;
import javax.swing.Timer;
import javax.swing.table.DefaultTableModel;
import java.awt.BorderLayout;
import java.awt.FlowLayout;
import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.List;

/** Attack replay timeline: every login, alert and response in chronological order, playable like a video. */
class ReplayPanel extends JPanel {
    private static final DateTimeFormatter TIME =
            DateTimeFormatter.ofPattern("HH:mm:ss.SSS").withZone(ZoneId.systemDefault());
    private static final String[] SPEEDS = {"0.5x", "1x", "2x", "4x"};
    private static final double[] FACTORS = {0.5, 1, 2, 4};
    private static final int BASE_DELAY_MS = 600;

    private final AuthService auth;
    private final DefaultTableModel model = UiUtil.readOnlyModel("T+", "Time", "Type", "What happened");
    private final JTable table = UiUtil.table(model);
    private final JSlider position = new JSlider(0, 0, 0);
    private final JButton replayBtn = new JButton("Replay from start");
    private final JButton stopBtn = new JButton("Pause");
    private final JButton showAllBtn = new JButton("Show all");
    private final JComboBox<String> speedBox = new JComboBox<>(SPEEDS);
    private final JLabel info = new JLabel("No events yet.");

    private List<TimelineEntry> entries = new ArrayList<>();
    private Timer timer;
    private boolean updating;

    ReplayPanel(AuthService auth) {
        this.auth = auth;
        setLayout(new BorderLayout(10, 10));
        setBorder(BorderFactory.createEmptyBorder(10, 10, 10, 10));

        speedBox.setSelectedIndex(1);
        JPanel controls = new JPanel(new FlowLayout(FlowLayout.LEFT, 10, 4));
        controls.add(replayBtn);
        controls.add(stopBtn);
        controls.add(showAllBtn);
        controls.add(new JLabel("Speed:"));
        controls.add(speedBox);

        JPanel north = new JPanel(new BorderLayout(0, 4));
        north.add(controls, BorderLayout.NORTH);
        north.add(position, BorderLayout.CENTER);
        north.add(info, BorderLayout.SOUTH);
        add(north, BorderLayout.NORTH);

        UiUtil.badgeColumn(table, 2);
        UiUtil.widths(table, 70, 100, 120, 800);
        add(UiUtil.titledTable("Timeline (drag the slider to scrub)", table), BorderLayout.CENTER);

        replayBtn.addActionListener(e -> startReplay());
        stopBtn.addActionListener(e -> stopTimer());
        showAllBtn.addActionListener(e -> {
            stopTimer();
            reload();
        });
        speedBox.addActionListener(e -> {
            if (timer != null) timer.setDelay(delay());
        });
        position.addChangeListener(e -> {
            if (!updating) {
                stopTimer();
                showUpTo(position.getValue());
            }
        });
    }

    /** New events are shown live, unless a replay is currently playing. */
    void refresh() {
        if (timer != null && timer.isRunning()) return;
        reload();
    }

    private void reload() {
        entries = auth.getTimeline();
        setPosition(entries.size());
    }

    private void startReplay() {
        stopTimer();
        entries = auth.getTimeline();
        if (entries.isEmpty()) {
            info.setText("Nothing to replay yet. Run an attack first.");
            return;
        }
        setPosition(0);
        timer = new Timer(delay(), e -> advance());
        timer.start();
    }

    private void advance() {
        int next = position.getValue() + 1;
        if (next > entries.size()) {
            stopTimer();
            return;
        }
        setPosition(next);
    }

    private void stopTimer() {
        if (timer != null) timer.stop();
    }

    private int delay() {
        return (int) (BASE_DELAY_MS / FACTORS[speedBox.getSelectedIndex()]);
    }

    private void setPosition(int value) {
        updating = true;
        position.setMaximum(entries.size());
        position.setValue(value);
        updating = false;
        showUpTo(value);
    }

    private void showUpTo(int count) {
        model.setRowCount(0);
        if (entries.isEmpty()) {
            info.setText("No events yet.");
            return;
        }
        long t0 = entries.get(0).getTimestamp();
        int n = Math.min(count, entries.size());
        for (int i = 0; i < n; i++) {
            TimelineEntry e = entries.get(i);
            model.addRow(new Object[]{
                    String.format("+%.1fs", (e.getTimestamp() - t0) / 1000.0),
                    TIME.format(Instant.ofEpochMilli(e.getTimestamp())),
                    e.label(), e.getText()});
        }
        info.setText("Showing " + n + " of " + entries.size() + " events");
        if (n > 0) table.scrollRectToVisible(table.getCellRect(n - 1, 0, true));
    }
}
