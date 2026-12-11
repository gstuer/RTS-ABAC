package com.gstuer.casc.common;

import java.io.IOException;
import java.math.BigInteger;
import java.net.InetAddress;
import java.net.NetworkInterface;
import java.net.SocketException;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.SortedSet;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

/**
 * Warns if a component runs in a way that impairs its timing: without real-time scheduling, on cores whose clock varies
 * with the load, or on a core that handles the reception at one of the interfaces the component uses. The kernel
 * processes the frames received at an interface on the cores of its receive interrupts and of its receive packet
 * steering (RPS), so that a busy component on such a core delays the reception. The check reads /proc and /sys and
 * needs no privileges; a value it cannot read is not checked.
 */
public final class HostConfigurationCheck {
    // Real-time policies of sched(7): SCHED_FIFO, SCHED_RR, and SCHED_DEADLINE
    private static final Set<Integer> REAL_TIME_POLICIES = Set.of(1, 2, 6);
    private static final Map<Integer, String> POLICY_NAMES = Map.of(0, "SCHED_OTHER", 1, "SCHED_FIFO", 2, "SCHED_RR",
            3, "SCHED_BATCH", 5, "SCHED_IDLE", 6, "SCHED_DEADLINE");
    private static final String GOVERNOR = "performance";
    private static final Pattern ROOT_HUB = Pattern.compile("usb\\d+");
    private static final Pattern IRQ_NUMBER = Pattern.compile("\\d+");

    private HostConfigurationCheck() {
    }

    /**
     * Prints a warning for each setting of the host that impairs the timing of this process.
     *
     * @param interfaceNames the names of the network interfaces the process receives at, e.g. eth0
     */
    public static void warnIfMisconfigured(Collection<String> interfaceNames) {
        check(Path.of("/"), interfaceNames).forEach(System.err::println);
    }

    /**
     * The network interfaces a process that is bound to the given address receives at: the interface of the address,
     * or, without an address, all interfaces that are up, except the loopback interface.
     *
     * @param bindAddress the address the process is bound to, or {@code null} for any address
     * @return the names of the interfaces
     */
    public static List<String> interfacesOf(InetAddress bindAddress) {
        try {
            if (bindAddress != null && !bindAddress.isAnyLocalAddress()) {
                NetworkInterface networkInterface = NetworkInterface.getByInetAddress(bindAddress);
                return networkInterface == null ? List.of() : List.of(networkInterface.getName());
            }
            List<String> names = new ArrayList<>();
            for (NetworkInterface networkInterface : Collections.list(NetworkInterface.getNetworkInterfaces())) {
                if (networkInterface.isUp() && !networkInterface.isLoopback()) {
                    names.add(networkInterface.getName());
                }
            }
            return names;
        } catch (SocketException exception) {
            return List.of();
        }
    }

    static List<String> check(Path root, Collection<String> interfaceNames) {
        List<String> warnings = new ArrayList<>();
        Path proc = root.resolve("proc");
        Path sys = root.resolve("sys");

        read(proc.resolve("thread-self/stat")).flatMap(HostConfigurationCheck::schedulingOf).ifPresent(scheduling -> {
            if (!REAL_TIME_POLICIES.contains(scheduling[0])) {
                warnings.add(String.format("[Warning] This process runs with %s at priority %d instead of real-time "
                                + "scheduling, so that tasks of normal priority can delay it (e.g. sudo chrt -r 99).",
                        POLICY_NAMES.getOrDefault(scheduling[0], "policy " + scheduling[0]), scheduling[1]));
            }
        });

        Optional<SortedSet<Integer>> allowed = read(proc.resolve("thread-self/status"))
                .flatMap(HostConfigurationCheck::allowedCoresOf);
        if (allowed.isEmpty()) {
            return warnings;
        }

        Map<String, SortedSet<Integer>> coresByGovernor = new TreeMap<>();
        for (int core : allowed.get()) {
            read(sys.resolve("devices/system/cpu/cpu" + core + "/cpufreq/scaling_governor")).map(String::strip)
                    .filter(governor -> !governor.equals(GOVERNOR))
                    .ifPresent(governor -> coresByGovernor.computeIfAbsent(governor, key -> new TreeSet<>()).add(core));
        }
        coresByGovernor.forEach((governor, cores) -> {
            boolean single = cores.size() == 1;
            warnings.add(String.format("[Warning] This process runs on %s with the CPU frequency governor %s instead "
                            + "of %s, so that %s clock, and thus the processing time of a message, varies with the "
                            + "load (echo %s | sudo tee /sys/devices/system/cpu/cpu*/cpufreq/scaling_governor).",
                    describe(cores), governor, GOVERNOR, single ? "its" : "their", GOVERNOR));
        });

        String interrupts = read(proc.resolve("interrupts")).orElse("");
        for (String interfaceName : interfaceNames) {
            // A USB network interface receives through the interrupt of its USB host controller
            Set<String> interruptNames = new LinkedHashSet<>(List.of(interfaceName));
            interruptNames.addAll(usbRootHubsOf(sys, interfaceName));
            Map<Integer, SortedSet<Integer>> interruptCores = interruptCoresOf(interrupts, interruptNames);
            SortedSet<Integer> receiving = new TreeSet<>();
            interruptCores.forEach((irq, cores) -> receiving.addAll(cores.isEmpty()
                    ? read(proc.resolve("irq/" + irq + "/smp_affinity_list")).map(HostConfigurationCheck::parseCpuList)
                    .orElse(new TreeSet<>()) : cores));
            SortedSet<Integer> steering = rpsCoresOf(sys, interfaceName);
            receiving.addAll(steering);
            if (receiving.isEmpty()) {
                warnings.add(String.format("[Warning] The cores that handle the reception at %s could not be "
                        + "determined, so that this process may delay it.", interfaceName));
                continue;
            }
            SortedSet<Integer> shared = new TreeSet<>(allowed.get());
            shared.retainAll(receiving);
            if (!shared.isEmpty()) {
                SortedSet<Integer> others = new TreeSet<>(allowed.get());
                others.removeAll(receiving);
                List<String> handlers = new ArrayList<>();
                if (!interruptCores.isEmpty()) {
                    handlers.add("receive interrupts: IRQ " + interruptCores.keySet().stream().map(String::valueOf)
                            .collect(Collectors.joining(", ")));
                }
                if (!steering.isEmpty()) {
                    handlers.add("receive packet steering");
                }
                warnings.add(String.format("[Warning] This process may run on %s, which %s the reception at %s "
                                + "(%s), so that it can delay the reception when it is busy. Pin it to other cores%s.",
                        describe(shared), shared.size() == 1 ? "handles" : "handle", interfaceName,
                        String.join("; ", handlers),
                        others.isEmpty() ? "" : ", e.g. taskset -c " + format(others)));
            }
        }
        return warnings;
    }

    /**
     * The scheduling policy and the real-time priority of /proc/[pid]/stat (fields 41 and 40 of proc(5)).
     */
    static Optional<int[]> schedulingOf(String stat) {
        // The name of the command in parentheses may contain spaces
        String[] fields = stat.substring(stat.lastIndexOf(')') + 2).strip().split("\\s+");
        if (fields.length < 39) {
            return Optional.empty();
        }
        return Optional.of(new int[]{Integer.parseInt(fields[38]), Integer.parseInt(fields[37])});
    }

    static Optional<SortedSet<Integer>> allowedCoresOf(String status) {
        return status.lines().filter(line -> line.startsWith("Cpus_allowed_list:")).findFirst()
                .map(line -> parseCpuList(line.substring(line.indexOf(':') + 1)));
    }

    /**
     * The cores that handled interrupts whose action names one of the given names, by interrupt, e.g. eth0, eth0-rx-0,
     * or xhci-hcd:usb1. An interrupt that has not occurred yet has no cores.
     */
    static Map<Integer, SortedSet<Integer>> interruptCoresOf(String interrupts, Collection<String> names) {
        Map<Integer, SortedSet<Integer>> result = new TreeMap<>();
        List<String> lines = interrupts.lines().toList();
        if (lines.isEmpty()) {
            return result;
        }
        int cores = lines.get(0).strip().split("\\s+").length;
        for (String line : lines.subList(1, lines.size())) {
            String[] parts = line.strip().split(":", 2);
            if (parts.length < 2 || !IRQ_NUMBER.matcher(parts[0]).matches()) {
                continue;
            }
            String[] tokens = parts[1].strip().split("[\\s,]+");
            boolean matches = false;
            for (int index = cores; index < tokens.length && !matches; index++) {
                String token = tokens[index];
                matches = names.stream().anyMatch(name -> token.equals(name) || token.startsWith(name + "-")
                        || token.endsWith(":" + name));
            }
            if (matches) {
                SortedSet<Integer> handling = new TreeSet<>();
                for (int core = 0; core < cores && core < tokens.length; core++) {
                    if (!tokens[core].equals("0")) {
                        handling.add(core);
                    }
                }
                result.put(Integer.parseInt(parts[0]), handling);
            }
        }
        return result;
    }

    /**
     * The root hubs of the USB host controller of a USB network interface, e.g. usb1 and usb2, of which the controller
     * names its interrupt after one; none if the interface is not attached to USB.
     */
    static List<String> usbRootHubsOf(Path sys, String interfaceName) {
        try {
            Path device = sys.resolve("class/net").resolve(interfaceName).resolve("device").toRealPath();
            for (Path path = device; path != null && path.getFileName() != null; path = path.getParent()) {
                if (ROOT_HUB.matcher(path.getFileName().toString()).matches()) {
                    List<String> hubs = new ArrayList<>();
                    try (DirectoryStream<Path> siblings = Files.newDirectoryStream(path.getParent(), "usb*")) {
                        for (Path sibling : siblings) {
                            if (ROOT_HUB.matcher(sibling.getFileName().toString()).matches()) {
                                hubs.add(sibling.getFileName().toString());
                            }
                        }
                    }
                    Collections.sort(hubs);
                    return hubs;
                }
            }
        } catch (IOException exception) {
            // Not a USB network interface or no sysfs
        }
        return List.of();
    }

    static SortedSet<Integer> rpsCoresOf(Path sys, String interfaceName) {
        SortedSet<Integer> cores = new TreeSet<>();
        try (DirectoryStream<Path> queues = Files.newDirectoryStream(sys.resolve("class/net").resolve(interfaceName)
                .resolve("queues"), "rx-*")) {
            for (Path queue : queues) {
                read(queue.resolve("rps_cpus")).ifPresent(mask -> cores.addAll(parseCpuMask(mask)));
            }
        } catch (IOException exception) {
            // No receive queues in sysfs
        }
        return cores;
    }

    /**
     * Parses a list of cores such as 0,2-3.
     */
    static SortedSet<Integer> parseCpuList(String list) {
        SortedSet<Integer> cores = new TreeSet<>();
        for (String range : list.strip().split(",")) {
            if (range.isBlank()) {
                continue;
            }
            String[] bounds = range.strip().split("-");
            int first = Integer.parseInt(bounds[0]);
            int last = Integer.parseInt(bounds[bounds.length - 1]);
            for (int core = first; core <= last; core++) {
                cores.add(core);
            }
        }
        return cores;
    }

    /**
     * Parses a hexadecimal mask of cores such as 00000000,0000000e.
     */
    static SortedSet<Integer> parseCpuMask(String mask) {
        SortedSet<Integer> cores = new TreeSet<>();
        String digits = mask.strip().replace(",", "");
        if (digits.isEmpty()) {
            return cores;
        }
        BigInteger bits = new BigInteger(digits, 16);
        for (int core = 0; core < bits.bitLength(); core++) {
            if (bits.testBit(core)) {
                cores.add(core);
            }
        }
        return cores;
    }

    /**
     * Describes cores as "core 0" or "cores 0,2-3".
     */
    static String describe(SortedSet<Integer> cores) {
        return (cores.size() == 1 ? "core " : "cores ") + format(cores);
    }

    /**
     * Formats cores as a list such as 0,2-3.
     */
    static String format(SortedSet<Integer> cores) {
        List<String> ranges = new ArrayList<>();
        Integer first = null;
        Integer last = null;
        for (int core : cores) {
            if (last != null && core == last + 1) {
                last = core;
                continue;
            }
            if (first != null) {
                ranges.add(first.equals(last) ? String.valueOf(first) : first + "-" + last);
            }
            first = core;
            last = core;
        }
        if (first != null) {
            ranges.add(first.equals(last) ? String.valueOf(first) : first + "-" + last);
        }
        return String.join(",", ranges);
    }

    private static Optional<String> read(Path path) {
        try {
            return Optional.of(Files.readString(path));
        } catch (IOException | RuntimeException exception) {
            return Optional.empty();
        }
    }
}
