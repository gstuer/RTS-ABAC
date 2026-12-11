package com.gstuer.casc.pasp;

import com.gstuer.casc.common.HostConfigurationCheck;
import com.gstuer.casc.common.cryptography.Authenticator;
import com.gstuer.casc.common.cryptography.AuthenticatorFactory;
import com.gstuer.casc.common.egress.AccessControlMessageEgressHandler;
import com.gstuer.casc.common.ingress.AccessControlMessageIngressHandler;
import com.gstuer.casc.common.message.AccessControlMessage;
import org.apache.commons.cli.CommandLine;
import org.apache.commons.cli.CommandLineParser;
import org.apache.commons.cli.DefaultParser;
import org.apache.commons.cli.HelpFormatter;
import org.apache.commons.cli.Option;
import org.apache.commons.cli.Options;
import org.apache.commons.cli.ParseException;

import java.io.IOException;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Optional;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

public class App {
    private static final int UDP_PORT_INCOMING = 10000;
    private static final int UDP_PORT_OUTGOING = 10001;
    private static final long POLICY_FILE_CHECK_PERIOD_MILLISECONDS = 500;

    public static void main(String[] args) {
        System.out.println("PASP - Policy Administration & Storage Point");

        // Configure SLF4J logging verbosity
        System.setProperty("slf4j.internal.verbosity", "WARN");
        System.setProperty("org.slf4j.simpleLogger.defaultLogLevel", "WARN");

        // Parse command line arguments without required options to avoid help dialog not being printed in case of missing arguments
        CommandLine commandLine;
        try {
            commandLine = parseCommandLine(args, false);
        } catch (ParseException exception) {
            System.err.println(exception.getMessage());
            return;
        }

        // Print help dialog if requested by user
        if (commandLine.hasOption("h")) {
            displayHelp();
            return;
        }

        // Parse command line arguments with required options
        try {
            commandLine = parseCommandLine(args, true);
        } catch (ParseException exception) {
            System.err.println(exception.getMessage());
            return;
        }

        // Parse the addresses from command line arguments
        InetAddress authenticationAuthority;
        InetAddress bindAddress = null;
        try {
            authenticationAuthority = InetAddress.getByName(commandLine.getOptionValue("authentication"));
            if (commandLine.hasOption("bind")) {
                bindAddress = InetAddress.getByName(commandLine.getOptionValue("bind"));
            }
        } catch (UnknownHostException exception) {
            System.err.println("Resolving a hostname failed: " + exception.getMessage());
            return;
        }
        HostConfigurationCheck.warnIfMisconfigured(HostConfigurationCheck.interfacesOf(bindAddress));

        // Parse authenticator from command line arguments
        Optional<Authenticator<?, ?>> optionalAuthenticator = AuthenticatorFactory.createByIdentifier(commandLine.getOptionValue("crypto"));
        if (optionalAuthenticator.isEmpty()) {
            System.err.println("Parsing cryptographic algorithm failed: Unknown algorithm.");
            return;
        }

        // Read the policy configuration
        Path policyPath = Path.of(commandLine.getOptionValue("policies"));
        byte[] document;
        PolicyConfiguration configuration;
        try {
            document = Files.readAllBytes(policyPath);
            configuration = PolicyConfiguration.readFrom(document);
        } catch (IOException | IllegalArgumentException exception) {
            System.err.println("Reading the policy configuration failed: " + exception.getMessage());
            return;
        }

        // Construct controller
        BlockingQueue<AccessControlMessage<?>> egressQueue = new LinkedBlockingQueue<>();
        PolicyController controller = new PolicyController(egressQueue, authenticationAuthority,
                optionalAuthenticator.get(), configuration);

        // Construct ingress and egress handlers
        AccessControlMessageEgressHandler egressHandler = new AccessControlMessageEgressHandler(bindAddress, UDP_PORT_OUTGOING, UDP_PORT_INCOMING, egressQueue);
        AccessControlMessageIngressHandler ingressHandler = new AccessControlMessageIngressHandler(bindAddress, UDP_PORT_INCOMING, controller::handleRequest);

        // Start handler threads
        ExecutorService threadPool = Executors.newFixedThreadPool(2);
        threadPool.submit(() -> runHandler("egress", egressHandler::open));
        threadPool.submit(() -> runHandler("ingress", ingressHandler::open));

        // Observe the policy configuration
        ScheduledExecutorService watcherExecutor = Executors.newSingleThreadScheduledExecutor();
        watcherExecutor.scheduleWithFixedDelay(new PolicyFileWatcher(policyPath, document, controller::updateConfiguration),
                POLICY_FILE_CHECK_PERIOD_MILLISECONDS, POLICY_FILE_CHECK_PERIOD_MILLISECONDS, TimeUnit.MILLISECONDS);
    }

    /**
     * Runs a message handler and reports its failure, so that a PASP which stopped communicating does not look like one
     * that is idle: a handler submitted to an executor service would otherwise fail silently, as nothing inspects the
     * result of its execution.
     *
     * @param name    the name of the handler, as it appears in the failure message
     * @param handler the handler to be run
     */
    private static void runHandler(String name, Runnable handler) {
        try {
            handler.run();
        } catch (RuntimeException | Error throwable) {
            System.err.printf("[PASP] The %s handler stopped: %s\n", name, throwable);
            throwable.printStackTrace();
        }
    }

    private static CommandLine parseCommandLine(String[] args, boolean parseWithRequiredOptions) throws ParseException {
        CommandLineParser parser = new DefaultParser(false);
        return parser.parse(getCommandLineOptions(parseWithRequiredOptions), args, false);
    }

    private static void displayHelp() {
        HelpFormatter formatter = new HelpFormatter();
        formatter.printHelp("app", getCommandLineOptions(true), true);
    }

    private static Options getCommandLineOptions(boolean enableRequiredOptions) {
        Options options = new Options();
        options.addOption(Option.builder()
                .longOpt("authentication")
                .desc("set the hostname or address of the authentication authority")
                .numberOfArgs(1)
                .argName("hostname")
                .required(enableRequiredOptions)
                .build());
        options.addOption(Option.builder()
                .longOpt("crypto")
                .desc("set the identifier of the cryptographic algorithm")
                .numberOfArgs(1)
                .argName("algorithm")
                .required(enableRequiredOptions)
                .build());
        options.addOption(Option.builder()
                .longOpt("policies")
                .desc("set the path of the JSON document stating the access control policies")
                .numberOfArgs(1)
                .argName("path")
                .required(enableRequiredOptions)
                .build());
        options.addOption(Option.builder()
                .longOpt("bind")
                .desc("set the address this component uses, so that several components can share a host")
                .numberOfArgs(1)
                .argName("address")
                .build());
        options.addOption(Option.builder("h")
                .longOpt("help")
                .desc("display this help message")
                .build());
        return options;
    }
}
