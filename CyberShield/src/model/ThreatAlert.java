package model;

import java.util.List;

/** An explainable alert: what happened, why it was flagged, the evidence, and what the system did about it. */
public class ThreatAlert {
    private final long timestamp;
    private final ThreatType type;
    private final ThreatLevel level;
    private final String subject;       // "Account admin" or "IP 1.2.3.4"
    private final int riskScore;        // 0-100
    private final String explanation;   // human-readable reason
    private final List<String> evidence;
    private String action = "Logged only";

    public ThreatAlert(long timestamp, ThreatType type, ThreatLevel level, String subject,
                       int riskScore, String explanation, List<String> evidence) {
        this.timestamp = timestamp;
        this.type = type;
        this.level = level;
        this.subject = subject;
        this.riskScore = riskScore;
        this.explanation = explanation;
        this.evidence = evidence;
    }

    public long getTimestamp() { return timestamp; }
    public ThreatType getType() { return type; }
    public ThreatLevel getLevel() { return level; }
    public String getSubject() { return subject; }
    public int getRiskScore() { return riskScore; }
    public String getExplanation() { return explanation; }
    public List<String> getEvidence() { return evidence; }
    public String getAction() { return action; }
    public void setAction(String action) { this.action = action; }

    @Override
    public String toString() {
        return "[" + level + "] " + type.getLabel() + " - " + subject + ": " + explanation;
    }
}
