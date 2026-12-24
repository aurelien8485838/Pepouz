package fr.bloquepub.app;

/** Names that exist only on the user's own network: router, printer, office server.
 * A public resolver can only deny them, and would learn them for nothing.
 * Closed list on purpose: a network must never be able to claim a public name for itself. */
final class LocalNames {
    private LocalNames() {}
    // Reserved by RFC 6761, 6762, 8375 or by ICANN for private use, or never delegated in the public root.
    private static final String[] SUFFIXES = {"home.arpa", "home", "lan", "local", "localdomain", "internal", "intranet", "private", "corp",
            "10.in-addr.arpa", "168.192.in-addr.arpa"};
    static boolean contains(String name) {
        if (name == null || name.isEmpty()) return false;
        String n = name.endsWith(".") ? name.substring(0, name.length() - 1) : name;
        if (n.isEmpty()) return false;
        if (n.indexOf('.') < 0) return true;
        for (String s : SUFFIXES) if (n.length() > s.length() && n.endsWith(s) && n.charAt(n.length() - s.length() - 1) == '.') return true;
        return n.equals("home.arpa");
    }
}
