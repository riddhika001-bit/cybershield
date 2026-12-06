package ui;

import service.AuthService;
import service.TwilioNotifier;

import javax.swing.JFrame;
import javax.swing.JTabbedPane;
import javax.swing.Timer;

/** The main window. Owns the AuthService and wires every tab to it. */
public class MainFrame extends JFrame {
    private final AuthService auth = new AuthService();
    private final TwilioNotifier twilio = TwilioNotifier.fromEnvironment();
    private final DashboardPanel dashboard = new DashboardPanel(auth);
    private final AlertsPanel alerts = new AlertsPanel(auth);
    private final ReplayPanel replay = new ReplayPanel(auth);
    private final AdminPanel admin = new AdminPanel(auth);

    public MainFrame() {
        super("CyberShield - Suspicious Login Detection System");
        setDefaultCloseOperation(EXIT_ON_CLOSE);

        JTabbedPane tabs = new JTabbedPane();
        tabs.addTab("Dashboard", dashboard);
        tabs.addTab("Login", new LoginPanel(auth));
        tabs.addTab("Attack Simulation", new SimulationPanel(auth));
        tabs.addTab("Threat Alerts", alerts);
        tabs.addTab("Attack Replay", replay);
        tabs.addTab("Admin", admin);
        add(tabs);

        // repaint whenever the engine changes, plus once per second for live risk decay and lock countdowns
        auth.addChangeListener(this::refreshAll);
        auth.addAlertListener(twilio::notifyAsync);
        new Timer(1000, e -> dashboard.refresh()).start();

        setSize(1200, 780);
        setLocationRelativeTo(null);
    }

    private void refreshAll() {
        dashboard.refresh();
        alerts.refresh();
        replay.refresh();
        admin.refresh();
    }
}
