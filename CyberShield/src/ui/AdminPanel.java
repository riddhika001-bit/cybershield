package ui;

import service.AuthService;
import service.BlocklistService;

import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JComboBox;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JTable;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.table.DefaultTableModel;
import java.awt.BorderLayout;
import java.awt.FlowLayout;
import java.awt.GridLayout;
import java.util.Map;

/** Admin tools: IP blocklist, manual account unlock, auto-response switches and a full reset. */
class AdminPanel extends JPanel {
    private final AuthService auth;

    private final DefaultTableModel blockModel = UiUtil.readOnlyModel("Blocked IP", "Reason");
    private final JTable blockTable = UiUtil.table(blockModel);
    private final JTextField ipField = new JTextField(12);
    private final JTextField reasonField = new JTextField(18);
    private final JComboBox<String> userBox;
    private final JLabel status = new JLabel(" ");

    AdminPanel(AuthService auth) {
        this.auth = auth;
        setLayout(new BorderLayout(10, 10));
        setBorder(BorderFactory.createEmptyBorder(10, 10, 10, 10));

        // ---- left: blocklist ----
        UiUtil.widths(blockTable, 160, 400);
        JButton blockBtn = new JButton("Block IP");
        JButton unblockBtn = new JButton("Unblock selected");
        JPanel form = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 4));
        form.add(new JLabel("IP:"));
        form.add(ipField);
        form.add(new JLabel("Reason:"));
        form.add(reasonField);
        form.add(blockBtn);
        form.add(unblockBtn);
        JPanel left = new JPanel(new BorderLayout(0, 6));
        left.add(UiUtil.titledTable("Admin IP blocklist", blockTable), BorderLayout.CENTER);
        left.add(form, BorderLayout.SOUTH);

        // ---- right: account control + settings ----
        userBox = new JComboBox<>(auth.getUsernames().toArray(new String[0]));
        JButton unlockBtn = new JButton("Unlock account");
        JPanel unlock = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 4));
        unlock.add(userBox);
        unlock.add(unlockBtn);

        JCheckBox autoLock = new JCheckBox("Auto-lock accounts under attack", auth.getConfig().autoLock);
        JCheckBox autoBlock = new JCheckBox("Auto-block attacking IP addresses", auth.getConfig().autoBlock);
        JPanel toggles = new JPanel(new GridLayout(0, 1));
        toggles.add(autoLock);
        toggles.add(autoBlock);

        JTextArea rules = new JTextArea(auth.getConfig().summary().replace("  |  ", "\n"));
        rules.setEditable(false);
        rules.setOpaque(false);
        rules.setBorder(BorderFactory.createEmptyBorder(2, 6, 2, 6));

        JButton resetBtn = new JButton("Reset everything");
        JPanel reset = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 4));
        reset.add(resetBtn);

        JPanel right = new JPanel(new GridLayout(0, 1, 0, 8));
        right.add(UiUtil.titled("Locked accounts", unlock));
        right.add(UiUtil.titled("Automatic response", toggles));
        right.add(UiUtil.titled("Detection rules (edit service/SecurityConfig.java)", rules));
        right.add(UiUtil.titled("Maintenance", reset));

        JPanel center = new JPanel(new GridLayout(1, 2, 10, 0));
        center.add(left);
        center.add(right);
        add(center, BorderLayout.CENTER);
        add(status, BorderLayout.SOUTH);

        // ---- actions ----
        blockBtn.addActionListener(e -> {
            String ip = ipField.getText().trim();
            if (!BlocklistService.isValidIpv4(ip)) {
                status.setText("'" + ip + "' is not a valid IPv4 address.");
                return;
            }
            String reason = reasonField.getText().trim().isEmpty() ? "Blocked by admin" : reasonField.getText().trim();
            status.setText(auth.blockIp(ip, reason) ? "Blocked " + ip + "." : ip + " was already blocked.");
            ipField.setText("");
            reasonField.setText("");
        });
        unblockBtn.addActionListener(e -> {
            int row = blockTable.getSelectedRow();
            if (row < 0) {
                status.setText("Select an IP in the table first.");
                return;
            }
            String ip = String.valueOf(blockModel.getValueAt(row, 0));
            status.setText(auth.unblockIp(ip) ? "Unblocked " + ip + "." : "Could not unblock " + ip + ".");
        });
        unlockBtn.addActionListener(e -> {
            String user = String.valueOf(userBox.getSelectedItem());
            status.setText(auth.unlockAccount(user) ? "Unlocked '" + user + "'." : "'" + user + "' is not locked.");
        });
        autoLock.addActionListener(e -> auth.getConfig().autoLock = autoLock.isSelected());
        autoBlock.addActionListener(e -> auth.getConfig().autoBlock = autoBlock.isSelected());
        resetBtn.addActionListener(e -> {
            int answer = JOptionPane.showConfirmDialog(this,
                    "Clear all logs, alerts, locks and the blocklist?", "Reset CyberShield",
                    JOptionPane.YES_NO_OPTION);
            if (answer == JOptionPane.YES_OPTION) {
                auth.reset();
                status.setText("System reset.");
            }
        });

        refresh();
    }

    void refresh() {
        blockModel.setRowCount(0);
        for (Map.Entry<String, String> e : auth.getBlocklist().entrySet()) {
            blockModel.addRow(new Object[]{e.getKey(), e.getValue()});
        }
    }
}
