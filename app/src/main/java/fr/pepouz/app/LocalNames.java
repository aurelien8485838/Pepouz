package fr.pepouz.app;

/** Names that exist only on the user's own network: router, printer, office server.
 * A public resolver can only deny them, and would learn them for nothing.
 * Closed list on purpose: a network must never be able to claim a public name for itself. */
final class LocalNames {
    private LocalNames() {}
    // Reserved by RFC 6761, 6762, 8375 or by ICANN for private use, or never delegated in the public root.
    private static final String[] SUFFIXES = {"home.arpa", "home", "lan", "local", "localdomain", "internal", "intranet", "private", "corp",
            "10.in-addr.arpa", "168.192.in-addr.arpa", "254.169.in-addr.arpa", "c.f.ip6.arpa", "d.f.ip6.arpa", "8.e.f.ip6.arpa",
            "16.172.in-addr.arpa", "17.172.in-addr.arpa", "18.172.in-addr.arpa", "19.172.in-addr.arpa", "20.172.in-addr.arpa", "21.172.in-addr.arpa",
            "22.172.in-addr.arpa", "23.172.in-addr.arpa", "24.172.in-addr.arpa", "25.172.in-addr.arpa", "26.172.in-addr.arpa", "27.172.in-addr.arpa",
            "28.172.in-addr.arpa", "29.172.in-addr.arpa", "30.172.in-addr.arpa", "31.172.in-addr.arpa"};
    static boolean contains(String name) {
        if (name == null || name.isEmpty()) return false;
        String n = name.endsWith(".") ? name.substring(0, name.length() - 1) : name;
        if (n.isEmpty()) return false;
        if (n.indexOf('.') < 0) return true;
        for (String s : SUFFIXES) if (n.length() > s.length() && n.endsWith(s) && n.charAt(n.length() - s.length() - 1) == '.') return true;
        return n.equals("home.arpa");
    }
}
