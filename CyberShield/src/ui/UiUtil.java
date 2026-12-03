package ui;

import model.ThreatLevel;

import javax.swing.BorderFactory;
import javax.swing.JComponent;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTable;
import javax.swing.SwingConstants;
import javax.swing.table.DefaultTableCellRenderer;
import javax.swing.table.DefaultTableModel;
import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Component;
import java.awt.Font;

/** Small helpers shared by all panels: colors, read-only tables, colored "badge" cells. */
final class UiUtil {
    static final Color GREEN = new Color(46, 125, 50);
    static final Color ORANGE = new Color(239, 108, 0);
    static final Color RED = new Color(198, 40, 40);
    static final Color PURPLE = new Color(106, 27, 154);
    static final Color GREY = new Color(96, 125, 139);
    static final Color BLUE = new Color(21, 101, 192);

    private UiUtil() {}

    static Color levelColor(ThreatLevel level) {
        return switch (level) {
            case LOW -> GREEN;
            case MEDIUM -> ORANGE;
            case HIGH -> RED;
            case CRITICAL -> PURPLE;
        };
    }

    static Color scoreColor(int healthScore) {
        if (healthScore >= 80) return GREEN;
        if (healthScore >= 50) return ORANGE;
        return RED;
    }

    /** Maps the text of a cell to a badge color (null = no badge). */
    static Color badgeColor(String text) {
        if (text == null) return null;
        String s = text.toUpperCase().replace("ALERT ", "");
        if (s.equals("CRITICAL")) return PURPLE;
        if (s.equals("HIGH")) return RED;
        if (s.equals("MEDIUM")) return ORANGE;
        if (s.equals("LOW") || s.equals("SUCCESS") || s.equals("ACTIVE") || s.equals("LOGIN OK")) return GREEN;
        if (s.equals("WRONG_PASSWORD") || s.equals("UNKNOWN_USER") || s.equals("FAILED")) return ORANGE;
        if (s.startsWith("LOCKED") || s.equals("ACCOUNT_LOCKED") || s.equals("IP_BLOCKED")
                || s.equals("BLOCKED") || s.equals("REJECTED")) return GREY;
        if (s.equals("ACTION")) return BLUE;
        return null;
    }

    static DefaultTableModel readOnlyModel(String... columns) {
        return new DefaultTableModel(columns, 0) {
            @Override
            public boolean isCellEditable(int row, int column) { return false; }
        };
    }

    static JTable table(DefaultTableModel model) {
        JTable t = new JTable(model);
        t.setRowHeight(24);
        t.setFillsViewportHeight(true);
        t.getTableHeader().setReorderingAllowed(false);
        return t;
    }

    static void badgeColumn(JTable table, int column) {
        table.getColumnModel().getColumn(column).setCellRenderer(new BadgeRenderer());
    }

    static void widths(JTable table, int... widths) {
        for (int i = 0; i < widths.length; i++) {
            table.getColumnModel().getColumn(i).setPreferredWidth(widths[i]);
        }
    }

    static JPanel titled(String title, JComponent content) {
        JPanel p = new JPanel(new BorderLayout());
        p.setBorder(BorderFactory.createTitledBorder(title));
        p.add(content, BorderLayout.CENTER);
        return p;
    }

    static JPanel titledTable(String title, JTable table) {
        return titled(title, new JScrollPane(table));
    }

    static JLabel boldLabel(String text, float size) {
        JLabel l = new JLabel(text);
        l.setFont(l.getFont().deriveFont(Font.BOLD, size));
        return l;
    }

    /** Draws a white-on-color pill for cells whose text maps to a badge color. */
    static class BadgeRenderer extends DefaultTableCellRenderer {
        BadgeRenderer() {
            setHorizontalAlignment(SwingConstants.CENTER);
            setOpaque(true);
        }

        @Override
        public Component getTableCellRendererComponent(JTable table, Object value, boolean selected,
                                                       boolean focus, int row, int column) {
            super.getTableCellRendererComponent(table, value, selected, focus, row, column);
            Color c = badgeColor(String.valueOf(value));
            if (c != null) {
                setBackground(selected ? c.darker() : c);
                setForeground(Color.WHITE);
            }
            return this;
        }
    }
}
