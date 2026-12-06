package web;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Lightweight dependency-free JSON builder and flat-object parser for the local dashboard API.
 */
public final class JsonUtil {

    private JsonUtil() {}

    public static String escape(String s) {
        if (s == null) return "null";
        StringBuilder sb = new StringBuilder(s.length() + 16);
        sb.append('"');
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"' -> sb.append("\\\"");
                case '\\' -> sb.append("\\\\");
                case '\b' -> sb.append("\\b");
                case '\f' -> sb.append("\\f");
                case '\n' -> sb.append("\\n");
                case '\r' -> sb.append("\\r");
                case '\t' -> sb.append("\\t");
                default -> {
                    if (c < 0x20) {
                        sb.append(String.format("\\u%04x", (int) c));
                    } else {
                        sb.append(c);
                    }
                }
            }
        }
        sb.append('"');
        return sb.toString();
    }

    public static String stringList(List<String> items) {
        StringBuilder sb = new StringBuilder("[");
        for (int i = 0; i < items.size(); i++) {
            if (i > 0) sb.append(',');
            sb.append(escape(items.get(i)));
        }
        sb.append(']');
        return sb.toString();
    }

    /**
     * Parses a flat JSON object into a string-keyed map (supports string, boolean, number, null values).
     */
    public static Map<String, Object> parseObject(String json) {
        if (json == null) return new LinkedHashMap<>();
        Parser p = new Parser(json);
        p.skipWs();
        if (!p.peek('{')) return new LinkedHashMap<>();
        return p.readObject();
    }

    public static String str(Map<String, Object> map, String key) {
        Object v = map.get(key);
        return v == null ? "" : String.valueOf(v);
    }

    public static Boolean bool(Map<String, Object> map, String key) {
        Object v = map.get(key);
        if (v instanceof Boolean b) return b;
        if (v instanceof String s) return Boolean.parseBoolean(s);
        return null;
    }

    private static final class Parser {
        private final String s;
        private int pos;

        Parser(String s) { this.s = s; }

        boolean hasMore() { return pos < s.length(); }
        boolean peek(char c) { return hasMore() && s.charAt(pos) == c; }
        char next() { return s.charAt(pos++); }

        void skipWs() {
            while (hasMore() && Character.isWhitespace(s.charAt(pos))) pos++;
        }

        void expect(char expected) {
            if (!hasMore() || s.charAt(pos) != expected) {
                throw new IllegalArgumentException("Expected '" + expected + "' at index " + pos);
            }
            pos++;
        }

        Object readValue() {
            if (!hasMore()) throw new IllegalArgumentException("Unexpected end of JSON");
            char c = s.charAt(pos);
            if (c == '"') return readString();
            if (c == '{') return readObject();
            if (c == '[') return readArray();
            if (c == 't' && s.startsWith("true", pos)) { pos += 4; return Boolean.TRUE; }
            if (c == 'f' && s.startsWith("false", pos)) { pos += 5; return Boolean.FALSE; }
            if (c == 'n' && s.startsWith("null", pos)) { pos += 4; return null; }
            if (c == '-' || Character.isDigit(c)) return readNumber();
            throw new IllegalArgumentException("Unsupported JSON value at index " + pos);
        }

        Map<String, Object> readObject() {
            Map<String, Object> map = new LinkedHashMap<>();
            expect('{');
            skipWs();
            if (peek('}')) { next(); return map; }
            while (hasMore()) {
                skipWs();
                String key = readString();
                skipWs();
                expect(':');
                skipWs();
                map.put(key, readValue());
                skipWs();
                if (peek(',')) {
                    next();
                } else if (peek('}')) {
                    next();
                    break;
                } else {
                    throw new IllegalArgumentException("Malformed JSON object near index " + pos);
                }
            }
            return map;
        }

        List<Object> readArray() {
            List<Object> list = new java.util.ArrayList<>();
            expect('[');
            skipWs();
            if (peek(']')) { next(); return list; }
            while (hasMore()) {
                skipWs();
                list.add(readValue());
                skipWs();
                if (peek(',')) {
                    next();
                } else if (peek(']')) {
                    next();
                    break;
                } else {
                    throw new IllegalArgumentException("Malformed JSON array near index " + pos);
                }
            }
            return list;
        }

        Number readNumber() {
            int start = pos;
            if (peek('-')) pos++;
            boolean isFloat = false;
            while (hasMore()) {
                char c = s.charAt(pos);
                if (Character.isDigit(c)) {
                    pos++;
                } else if (c == '.' || c == 'e' || c == 'E' || c == '+' || c == '-') {
                    isFloat = true;
                    pos++;
                } else {
                    break;
                }
            }
            String num = s.substring(start, pos);
            return isFloat ? Double.parseDouble(num) : Long.parseLong(num);
        }

        String readString() {
            expect('"');
            StringBuilder sb = new StringBuilder();
            while (hasMore()) {
                char c = next();
                if (c == '"') return sb.toString();
                if (c == '\\') {
                    if (!hasMore()) throw new IllegalArgumentException("Unterminated escape");
                    char esc = next();
                    switch (esc) {
                        case '"', '\\', '/' -> sb.append(esc);
                        case 'b' -> sb.append('\b');
                        case 'f' -> sb.append('\f');
                        case 'n' -> sb.append('\n');
                        case 'r' -> sb.append('\r');
                        case 't' -> sb.append('\t');
                        case 'u' -> {
                            if (pos + 4 > s.length()) throw new IllegalArgumentException("Invalid unicode escape");
                            sb.append((char) Integer.parseInt(s.substring(pos, pos + 4), 16));
                            pos += 4;
                        }
                        default -> throw new IllegalArgumentException("Invalid escape \\" + esc);
                    }
                } else {
                    sb.append(c);
                }
            }
            throw new IllegalArgumentException("Unterminated string");
        }
    }
}
