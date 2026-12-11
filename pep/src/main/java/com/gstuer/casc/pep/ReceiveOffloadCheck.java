package com.gstuer.casc.pep;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.TimeUnit;

/**
 * Warns if the kernel merges the packets received at an interface before the DEP captures them. With a receive offload,
 * the kernel merges consecutive TCP segments, and with UDP GRO forwarding or GRO lists also UDP datagrams, into one
 * packet that exceeds the MTU. The DEP captures it as one frame and cannot send it at its other interface ("Message
 * too long"), so that its content is lost and a TCP connection has to retransmit it.
 */
public final class ReceiveOffloadCheck {
    // Offloads that merge received TCP segments, by their name in "ethtool -k"
    static final List<String> TCP_OFFLOADS = List.of("generic-receive-offload", "rx-gro-hw", "large-receive-offload");
    // Offloads that merge received UDP datagrams that are not addressed to a socket of the host
    static final List<String> UDP_OFFLOADS = List.of("rx-udp-gro-forwarding", "rx-gro-list");
    // Names that "ethtool -K" accepts besides the full ones
    private static final Map<String, String> SHORT_NAMES = Map.of("generic-receive-offload", "gro",
            "large-receive-offload", "lro");
    // ethtool may not be on the path of a user other than root
    private static final List<String> ETHTOOL = List.of("ethtool", "/usr/sbin/ethtool", "/sbin/ethtool");
    private static final long TIMEOUT_SECONDS = 5;

    private ReceiveOffloadCheck() {
    }

    /**
     * Prints a warning if an offload that merges received TCP segments or UDP datagrams is enabled at the interface,
     * or if the offloads cannot be read.
     *
     * @param interfaceName the name of the interface, e.g. eth0
     */
    public static void warnIfMerging(String interfaceName) {
        Optional<String> features = readFeatures(interfaceName);
        if (features.isEmpty()) {
            System.err.printf("[Warning] The receive offloads of %s could not be read (ethtool -k %s). If they merge "
                    + "received packets, the DEP cannot forward them.\n", interfaceName, interfaceName);
            return;
        }
        List<String> enabled = enabledOffloads(features.get());
        if (!enabled.isEmpty()) {
            System.err.println(describe(interfaceName, enabled));
        }
    }

    /**
     * The offloads that merge received packets and are enabled, in the order of the output of "ethtool -k". An offload
     * that cannot be changed ("on [fixed]") is enabled as well.
     *
     * @param ethtoolOutput the output of "ethtool -k"
     * @return the names of the enabled offloads
     */
    static List<String> enabledOffloads(String ethtoolOutput) {
        List<String> enabled = new ArrayList<>();
        for (String line : ethtoolOutput.split("\n")) {
            String[] feature = line.trim().split(":\\s*", 2);
            if (feature.length == 2 && (TCP_OFFLOADS.contains(feature[0]) || UDP_OFFLOADS.contains(feature[0]))
                    && feature[1].startsWith("on")) {
                enabled.add(feature[0]);
            }
        }
        return enabled;
    }

    static String describe(String interfaceName, List<String> enabled) {
        boolean tcp = enabled.stream().anyMatch(TCP_OFFLOADS::contains);
        boolean udp = enabled.stream().anyMatch(UDP_OFFLOADS::contains);
        String merged = tcp && udp ? "TCP segments and UDP datagrams" : tcp ? "TCP segments" : "UDP datagrams";
        List<String> disable = enabled.stream().map(name -> SHORT_NAMES.getOrDefault(name, name) + " off").toList();
        return String.format("[Warning] %s merges received %s (%s) into packets that exceed the MTU, which the DEP "
                        + "cannot forward. Disable: ethtool -K %s %s", interfaceName, merged,
                String.join(", ", enabled), interfaceName, String.join(" ", disable));
    }

    private static Optional<String> readFeatures(String interfaceName) {
        for (String ethtool : ETHTOOL) {
            try {
                Process process = new ProcessBuilder(ethtool, "-k", interfaceName).redirectErrorStream(true).start();
                // The output of a few kilobytes fits the pipe, so that ethtool ends before it is read
                if (!process.waitFor(TIMEOUT_SECONDS, TimeUnit.SECONDS)) {
                    process.destroyForcibly();
                    continue;
                }
                String output = new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
                if (process.exitValue() == 0) {
                    return Optional.of(output);
                }
            } catch (IOException exception) {
                // Not found at this path
            } catch (InterruptedException exception) {
                Thread.currentThread().interrupt();
                return Optional.empty();
            }
        }
        return Optional.empty();
    }
}
