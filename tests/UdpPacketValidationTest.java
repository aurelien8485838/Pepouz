package fr.pepouz.app;

import java.util.Arrays;

public final class UdpPacketValidationTest {
    private static int assertions;

    public static void main(String[] args) {
        for (boolean ipv6 : new boolean[]{false, true}) {
            int udp = ipv6 ? 40 : 20;
            byte[] max = packet(ipv6, Packet.MTU, udp);
            check(Packet.parse(max, max.length) != null, "MTU exact");
            byte[] oversized = packet(ipv6, Packet.MTU + 1, udp);
            check(Packet.parse(oversized, oversized.length) == null, "MTU dépassée");
            check(PacketReason.classify(oversized, oversized.length) == PacketReason.SIZE, "diagnostic MTU");

            byte[] odd = packet(ipv6, udp + 9, udp);
            check(Packet.parse(odd, odd.length) != null, "checksum sur longueur impaire");
            check(Packet.parse(Arrays.copyOf(odd, odd.length + 1), odd.length) != null,
                    "ignorer la capacité inutilisée du tampon");
            for (int length = 0; length < odd.length; length++) {
                check(Packet.parse(odd, length) == null, "lecture tronquée");
            }
            odd[odd.length - 1] ^= 1;
            check(Packet.parse(odd, odd.length) == null, "checksum UDP incorrect");
            check(PacketReason.classify(odd, odd.length) == PacketReason.UDP_REJECTED, "diagnostic UDP");
            odd[odd.length - 1] ^= 1;
            Dns.put(odd, udp + 6, 0);
            check((Packet.parse(odd, odd.length) != null) == !ipv6, "checksum UDP omis");
        }

        byte[] options = packet(false, 33, 24);
        check(Packet.parse(options, options.length) != null, "options IPv4");
        options[8] ^= 1;
        check(Packet.parse(options, options.length) == null, "checksum d'en-tête IPv4 incorrect");
        check(PacketReason.classify(options, options.length) == PacketReason.IP_HEADER, "diagnostic IPv4");
        options[8] ^= 1;
        for (int flags : new int[]{0x8000, 0x2000, 0x0001}) {
            Dns.put(options, 6, flags);
            setIpv4Checksum(options, 24);
            check(Packet.parse(options, options.length) == null, "drapeau réservé ou fragment IPv4");
            check(PacketReason.classify(options, options.length) ==
                    (flags == 0x8000 ? PacketReason.IP_HEADER : PacketReason.IP_FRAGMENT), "diagnostic drapeaux");
        }
        Dns.put(options, 6, 0x4000);
        setIpv4Checksum(options, 24);
        check(Packet.parse(options, options.length) != null, "DF IPv4");

        byte[] atomic = TcpFramingTest.ipv6(new byte[]{1, 2, 3}, 44);
        check(Packet.parse(atomic, atomic.length) != null, "fragment atomique IPv6 valide");
        atomic[atomic.length - 1] ^= 1;
        check(Packet.parse(atomic, atomic.length) == null, "checksum UDP après extension");
        System.out.println("Validation UDP : " + assertions + " assertions OK");
    }

    private static byte[] packet(boolean ipv6, int size, int udp) {
        byte[] packet = new byte[size];
        int src = ipv6 ? 8 : 12;
        int dst = ipv6 ? 24 : 16;
        byte[] server = ipv6 ? Packet.SERVER6 : Packet.SERVER;
        packet[0] = (byte) (ipv6 ? 0x60 : 0x40 | udp / 4);
        packet[ipv6 ? 6 : 9] = 17;
        Dns.put(packet, ipv6 ? 4 : 2, ipv6 ? size - 40 : size);
        System.arraycopy(server, 0, packet, src, server.length);
        System.arraycopy(server, 0, packet, dst, server.length);
        packet[dst - 1] = 1;
        if (!ipv6) setIpv4Checksum(packet, udp);

        int length = size - udp;
        Dns.put(packet, udp, 12345);
        Dns.put(packet, udp + 2, 53);
        Dns.put(packet, udp + 4, length);
        int sum = 17 + length;
        for (int i = src; i < dst + server.length; i += 2) sum += Dns.u16(packet, i);
        int checksum = Packet.checksum(packet, udp, length, sum);
        Dns.put(packet, udp + 6, checksum == 0 ? 65535 : checksum);
        return packet;
    }

    private static void setIpv4Checksum(byte[] packet, int length) {
        Dns.put(packet, 10, 0);
        Dns.put(packet, 10, Packet.checksum(packet, 0, length, 0));
    }

    private static void check(boolean passed, String label) {
        if (!passed) throw new AssertionError(label);
        assertions++;
    }
}
