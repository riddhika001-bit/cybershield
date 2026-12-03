package model;

import java.util.List;

/** What the caller (GUI or simulator) gets back from a login attempt. */
public class LoginResult {
    private final LoginEvent event;
    private final List<ThreatAlert> alerts;
    private final String message;
    private final int risk;

    public LoginResult(LoginEvent event, List<ThreatAlert> alerts, String message, int risk) {
        this.event = event;
        this.alerts = alerts;
        this.message = message;
        this.risk = risk;
    }

    public LoginEvent getEvent() { return event; }
    public List<ThreatAlert> getAlerts() { return alerts; }
    public String getMessage() { return message; }
    public int getRisk() { return risk; }
}
