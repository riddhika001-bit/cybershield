package ui;

import model.LoginResult;
import model.ThreatAlert;
import service.AuthService;
import service.BlocklistService;

import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JComboBox;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JPasswordField;
import javax.swing.JScrollPane;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.GridLayout;
import java.util.Map;

/** Manual login form: try real and wrong credentials from any IP and watch how the system reacts. */
class LoginPanel extends JPanel {
    private final AuthService auth;

    private final JTextField userField = new JTextField(18);
    private final JPasswordField passField = new JPasswordField(18);
    private final JComboBox<String> ipBox = new JComboBox<>(new String[]{
            "192.168.1.10", "10.0.0.25", "203.0.113.45", "198.51.100.23"});
    private final JLabel resultLabel = UiUtil.boldLabel("Enter credentials and press Login", 16f);
    private final JTextArea details = new JTextArea();

    LoginPanel(AuthService auth) {
        this.auth = auth;
        setLayout(new BorderLayout(16, 16));
        setBorder(BorderFactory.createEmptyBorder(16, 16, 16, 16));

        ipBox.setEditable(true);

        JPanel form = new JPanel(new GridLayout(0, 2, 8, 10));
        form.add(new JLabel("Username"));
        form.add(userField);
        form.add(new JLabel("Password"));
        form.add(passField);
        form.add(new JLabel("Source IP address"));
        form.add(ipBox);

        JButton loginBtn = new JButton("Login");
        loginBtn.addActionListener(e -> doLogin());
        passField.addActionListener(e -> doLogin());
        JPanel buttons = new JPanel(new GridLayout(1, 1));
        buttons.add(loginBtn);

        StringBuilder hint = new StringBuilder("<html><b>Demo accounts</b><br>");
        for (Map.Entry<String, String> e : AuthService.DEMO_USERS.entrySet()) {
            hint.append(e.getKey()).append(" / ").append(e.getValue()).append("<br>");
        }
        hint.append("<br>Tip: type a wrong password 5 times for the same user to trigger a brute-force lock. "
                + "Change the IP between attempts to see the distributed-attack rule.</html>");
        JLabel hintLabel = new JLabel(hint.toString());

        JPanel left = new JPanel(new BorderLayout(0, 12));
        left.add(form, BorderLayout.NORTH);
        left.add(buttons, BorderLayout.CENTER);
        left.add(hintLabel, BorderLayout.SOUTH);

        details.setEditable(false);
        details.setLineWrap(true);
        details.setWrapStyleWord(true);
        JPanel right = new JPanel(new BorderLayout(0, 10));
        right.add(resultLabel, BorderLayout.NORTH);
        right.add(UiUtil.titled("What the security engine decided", new JScrollPane(details)), BorderLayout.CENTER);

        JPanel leftWrap = new JPanel(new BorderLayout());
        leftWrap.setPreferredSize(new java.awt.Dimension(420, 0));
        leftWrap.add(left, BorderLayout.NORTH);

        add(leftWrap, BorderLayout.WEST);
        add(right, BorderLayout.CENTER);
    }

    private void doLogin() {
        String user = userField.getText().trim();
        String pass = new String(passField.getPassword());
        String ip = String.valueOf(ipBox.getEditor().getItem()).trim();

        if (user.isEmpty() || pass.isEmpty()) {
            show("Please enter a username and a password.", UiUtil.GREY, "");
            return;
        }
        if (!BlocklistService.isValidIpv4(ip)) {
            show("'" + ip + "' is not a valid IPv4 address (example: 192.168.1.10).", UiUtil.GREY, "");
            return;
        }

        LoginResult r = auth.attemptLogin(user, pass, ip, System.currentTimeMillis());
        passField.setText("");

        StringBuilder sb = new StringBuilder();
        sb.append("Outcome: ").append(r.getEvent().getOutcome()).append('\n');
        sb.append("Current risk score for this user/IP: ").append(r.getRisk()).append("/100\n");
        if (r.getAlerts().isEmpty()) {
            sb.append("\nNo threat rule fired.");
        }
        for (ThreatAlert a : r.getAlerts()) {
            sb.append("\n[").append(a.getLevel()).append("] ").append(a.getType().getLabel()).append('\n');
            sb.append("Why: ").append(a.getExplanation()).append('\n');
            sb.append("Action taken: ").append(a.getAction()).append('\n');
        }

        Color color = r.getEvent().isSuccess() ? UiUtil.GREEN : UiUtil.RED;
        show(r.getMessage(), color, sb.toString());
    }

    private void show(String message, Color color, String detailText) {
        resultLabel.setText("<html>" + message + "</html>");
        resultLabel.setForeground(color);
        details.setText(detailText);
        details.setCaretPosition(0);
    }
}
