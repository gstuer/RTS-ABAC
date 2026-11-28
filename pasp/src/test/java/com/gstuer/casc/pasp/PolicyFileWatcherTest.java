package com.gstuer.casc.pasp;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

import static com.gstuer.casc.pasp.PolicyConfigurationTest.document;
import static com.gstuer.casc.pasp.PolicyConfigurationTest.policy;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Tests how a PASP observes its policy configuration, which is how an operator issues requests of the static
 * authorization.
 */
public class PolicyFileWatcherTest {
    private final List<PolicyConfiguration> updates = new ArrayList<>();

    /**
     * A modification of the document takes effect, and an unmodified document causes nothing.
     */
    @Test
    public void testModifiedDocumentIsTakenOver(@TempDir Path directory) throws Exception {
        Path path = directory.resolve("policies.json");
        String initial = document(List.of("127.0.0.1"), policy("a", "PT5S"));
        Files.writeString(path, initial);
        PolicyFileWatcher watcher = new PolicyFileWatcher(path, initial.getBytes(), this.updates::add);

        watcher.run();
        assertTrue(this.updates.isEmpty(), "An unmodified document must not cause an update.");

        Files.writeString(path, document(List.of("127.0.0.1"), policy("b", "PT5S")));
        watcher.run();
        watcher.run();
        assertEquals(1, this.updates.size());
        assertEquals("b", this.updates.get(0).policies().get(0).id());
    }

    /**
     * A document that is not valid, e.g. because it is being edited, is rejected without an update, so that the previous
     * configuration stays in effect until a valid document is available.
     */
    @Test
    public void testInvalidDocumentIsRejected(@TempDir Path directory) throws Exception {
        Path path = directory.resolve("policies.json");
        String initial = document(List.of("127.0.0.1"), policy("a", "PT5S"));
        Files.writeString(path, initial);
        PolicyFileWatcher watcher = new PolicyFileWatcher(path, initial.getBytes(), this.updates::add);

        Files.writeString(path, "{\"pdps\": [");
        watcher.run();
        assertTrue(this.updates.isEmpty());

        Files.writeString(path, document(List.of("127.0.0.1"), policy("b", "PT5S")));
        watcher.run();
        assertEquals(1, this.updates.size());
    }

    /**
     * A document that is temporarily missing does not end the observation, e.g. if an editor replaces the file.
     */
    @Test
    public void testMissingDocumentIsTolerated(@TempDir Path directory) throws Exception {
        Path path = directory.resolve("policies.json");
        String initial = document(List.of("127.0.0.1"), policy("a", "PT5S"));
        PolicyFileWatcher watcher = new PolicyFileWatcher(path, initial.getBytes(), this.updates::add);

        watcher.run();
        assertTrue(this.updates.isEmpty());

        Files.writeString(path, document(List.of("127.0.0.1"), policy("b", "PT5S")));
        watcher.run();
        assertEquals(1, this.updates.size());
    }
}
