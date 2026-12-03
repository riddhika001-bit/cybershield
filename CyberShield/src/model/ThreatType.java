package model;

/** Every kind of threat the detector can raise. */
public enum ThreatType {
    BRUTE_FORCE("Brute-force attack"),
    DISTRIBUTED_ATTACK("Distributed attack"),
    IP_ATTACK("IP-based attack"),
    USER_ENUMERATION("Credential stuffing / user enumeration"),
    SUSPICIOUS_SUCCESS("Suspicious successful login");

    private final String label;

    ThreatType(String label) { this.label = label; }

    public String getLabel() { return label; }
}
