package com.gstuer.casc.common;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.net.InetAddress;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Tests the check on the files of a DEP host of our testbed, a Raspberry Pi 5: eth0 receives through its own interrupt
 * and eth1, a USB network interface on bus 2, through the interrupt of the USB host controller, which is named after
 * bus 1. All receive interrupts occurred on core 0.
 */
class HostConfigurationCheckTest {
    private static final String INTERRUPTS = """
                       CPU0       CPU1       CPU2       CPU3
             106:  543104593          0          0          0  rp1_irq_chip   6 Level     eth0
             131:  551548699          0          0          0  rp1_irq_chip  31 Edge      xhci-hcd:usb1
             136:          1          0          0          0  rp1_irq_chip  36 Edge      xhci-hcd:usb3
             IPI0:      1234       5678       9012       3456  Rescheduling interrupts
            """;

    @TempDir
    Path root;

    private void host(int policy, int priority, String allowed, String governor, String rps) throws IOException {
        // Fields 1 to 41 of /proc/[pid]/stat, of which field 40 is the real-time priority and field 41 the policy
        StringBuilder stat = new StringBuilder("4711 (java main) S");
        for (int field = 4; field <= 39; field++) {
            stat.append(" 0");
        }
        stat.append(" ").append(priority).append(" ").append(policy).append(" 0 0 0\n");
        write("proc/thread-self/stat", stat.toString());
        write("proc/thread-self/status", "Name:\tjava\nCpus_allowed:\te\nCpus_allowed_list:\t" + allowed + "\n");
        write("proc/interrupts", INTERRUPTS);
        for (int core = 0; core < 4; core++) {
            write("sys/devices/system/cpu/cpu" + core + "/cpufreq/scaling_governor", governor + "\n");
        }
        write("sys/devices/platform/ethernet/net/eth0/queues/rx-0/rps_cpus", rps + "\n");
        Path usb = root.resolve("sys/devices/platform/xhci-hcd.0");
        Files.createDirectories(usb.resolve("usb1"));
        Files.createDirectories(usb.resolve("usb2/2-1/2-1:1.0/net/eth1/queues/rx-0"));
        Files.writeString(usb.resolve("usb2/2-1/2-1:1.0/net/eth1/queues/rx-0/rps_cpus"), "0\n");
        Files.createDirectories(root.resolve("sys/class/net"));
        Files.createSymbolicLink(root.resolve("sys/class/net/eth0"),
                root.resolve("sys/devices/platform/ethernet/net/eth0"));
        Files.createSymbolicLink(root.resolve("sys/class/net/eth1"), usb.resolve("usb2/2-1/2-1:1.0/net/eth1"));
        Files.createSymbolicLink(root.resolve("sys/devices/platform/ethernet/net/eth0/device"),
                root.resolve("sys/devices/platform/ethernet"));
        Files.createSymbolicLink(usb.resolve("usb2/2-1/2-1:1.0/net/eth1/device"), usb.resolve("usb2/2-1/2-1:1.0"));
    }

    private void write(String path, String content) throws IOException {
        Path file = root.resolve(path);
        Files.createDirectories(file.getParent());
        Files.writeString(file, content);
    }

    @Test
    void testConfigurationOfTheExperimentsPasses() throws IOException {
        host(2, 99, "1-3", "performance", "0");
        assertEquals(List.of(), HostConfigurationCheck.check(root, List.of("eth0", "eth1")));
    }

    @Test
    void testDefaultConfigurationWarnsOfEachSetting() throws IOException {
        host(0, 0, "0-3", "ondemand", "0");
        List<String> warnings = HostConfigurationCheck.check(root, List.of("eth0", "eth1"));
        assertEquals(4, warnings.size(), String.join("\n", warnings));
        assertTrue(warnings.get(0).contains("SCHED_OTHER at priority 0 instead of real-time scheduling"));
        assertTrue(warnings.get(1).contains("runs on cores 0-3 with the CPU frequency governor ondemand"),
                warnings.get(1));
        assertTrue(warnings.get(2).contains("core 0, which handles the reception at eth0 (receive interrupts: "
                + "IRQ 106)"), warnings.get(2));
        assertTrue(warnings.get(2).endsWith("e.g. taskset -c 1-3."), warnings.get(2));
        assertTrue(warnings.get(3).contains("reception at eth1 (receive interrupts: IRQ 131)"), warnings.get(3));
    }

    @Test
    void testReceivePacketSteeringCountsAsReception() throws IOException {
        host(2, 99, "1-3", "performance", "00000000,00000004");
        List<String> warnings = HostConfigurationCheck.check(root, List.of("eth0"));
        assertEquals(1, warnings.size(), String.join("\n", warnings));
        assertTrue(warnings.get(0).contains("core 2, which handles the reception at eth0 (receive interrupts: IRQ 106; "
                + "receive packet steering)"), warnings.get(0));
        assertTrue(warnings.get(0).endsWith("e.g. taskset -c 1,3."), warnings.get(0));
    }

    @Test
    void testUnknownReceptionIsReported() throws IOException {
        host(2, 99, "1-3", "performance", "0");
        List<String> warnings = HostConfigurationCheck.check(root, List.of("wlan0"));
        assertEquals(List.of("[Warning] The cores that handle the reception at wlan0 could not be determined, so that "
                + "this process may delay it."), warnings);
    }

    @Test
    void testMissingFilesAreNotChecked() {
        assertEquals(List.of(), HostConfigurationCheck.check(root, List.of("eth0")));
    }

    @Test
    void testUsbRootHubsOfTheHostController() throws IOException {
        host(2, 99, "1-3", "performance", "0");
        assertEquals(List.of("usb1", "usb2"), HostConfigurationCheck.usbRootHubsOf(root.resolve("sys"), "eth1"));
        assertEquals(List.of(), HostConfigurationCheck.usbRootHubsOf(root.resolve("sys"), "eth0"));
    }

    @Test
    void testInterruptCores() {
        assertEquals(Map.of(106, new TreeSet<>(Set.of(0))),
                HostConfigurationCheck.interruptCoresOf(INTERRUPTS, List.of("eth0")));
        assertEquals(Map.of(131, new TreeSet<>(Set.of(0))),
                HostConfigurationCheck.interruptCoresOf(INTERRUPTS, List.of("eth1", "usb1", "usb2")));
        assertTrue(HostConfigurationCheck.interruptCoresOf(INTERRUPTS, List.of("eth1")).isEmpty());
    }

    @Test
    void testCoreListsAndMasks() {
        assertEquals(new TreeSet<>(Set.of(0, 2, 3)), HostConfigurationCheck.parseCpuList("0,2-3\n"));
        assertEquals(new TreeSet<>(Set.of(0, 1, 2, 3)), HostConfigurationCheck.parseCpuMask("00000000,0000000f"));
        assertTrue(HostConfigurationCheck.parseCpuMask("0").isEmpty());
        assertEquals("0,2-3", HostConfigurationCheck.format(new TreeSet<>(Set.of(0, 2, 3))));
        assertEquals("1", HostConfigurationCheck.format(new TreeSet<>(Set.of(1))));
    }

    @Test
    void testInterfaceOfTheLoopbackAddress() {
        assertEquals(List.of("lo"), HostConfigurationCheck.interfacesOf(InetAddress.getLoopbackAddress()));
        assertFalse(HostConfigurationCheck.interfacesOf(null).contains("lo"));
    }
}
