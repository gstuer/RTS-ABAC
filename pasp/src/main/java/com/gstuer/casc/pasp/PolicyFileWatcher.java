package com.gstuer.casc.pasp;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.Objects;
import java.util.function.Consumer;

/**
 * Observes the policy configuration of a PASP, which is how an operator issues create, read, update, and delete requests:
 * an operator modifies the JSON document, and the PASP distributes the changes to the PDPs. A document that is not valid
 * is rejected as a whole and reported, so that a PASP keeps enforcing its previous configuration while the document is
 * being edited.
 */
public class PolicyFileWatcher implements Runnable {
    private final Path path;
    private final Consumer<PolicyConfiguration> consumer;
    private byte[] lastDocument;

    /**
     * Constructs a new watcher.
     *
     * @param path            the path of the JSON document
     * @param initialDocument the content of the JSON document that is already in effect
     * @param consumer        receives a modified policy configuration
     */
    public PolicyFileWatcher(Path path, byte[] initialDocument, Consumer<PolicyConfiguration> consumer) {
        this.path = Objects.requireNonNull(path);
        this.lastDocument = Objects.requireNonNull(initialDocument);
        this.consumer = Objects.requireNonNull(consumer);
    }

    /**
     * Checks the JSON document once for a modification.
     */
    @Override
    public void run() {
        byte[] document;
        try {
            document = Files.readAllBytes(this.path);
        } catch (IOException exception) {
            System.err.printf("[PASP] Reading the policy configuration failed: %s\n", exception.getMessage());
            return;
        }
        if (Arrays.equals(document, this.lastDocument)) {
            return;
        }

        this.lastDocument = document;
        try {
            this.consumer.accept(PolicyConfiguration.readFrom(document));
        } catch (IllegalArgumentException exception) {
            System.err.printf("[PASP] Modified policy configuration rejected, the previous one stays in effect: %s\n",
                    exception.getMessage());
        }
    }
}
