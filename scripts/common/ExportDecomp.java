// Export function inventory and bounded C pseudocode from the currently loaded program.
// Headless arguments: <new-output-dir> [max-functions=40] [name-or-address-regex=.*]
//                     [per-function-seconds=10] [total-export-seconds=90]
// @category Analysis

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;

import java.io.BufferedWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.regex.Pattern;

public class ExportDecomp extends GhidraScript {
    private static BufferedWriter newWriter(Path path) throws Exception {
        return Files.newBufferedWriter(path, StandardCharsets.UTF_8,
            StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE);
    }

    private static String cell(String value) {
        return value == null ? "" : value.replace('\t', ' ').replace('\r', ' ').replace('\n', ' ');
    }

    private static boolean entry(Function function) {
        return function.getSymbol().isExternalEntryPoint();
    }

    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 1 || args.length > 5 || currentProgram == null) {
            throw new IllegalArgumentException(
                "Usage: ExportDecomp.java <output-dir> [max-functions] [regex] [per-function-seconds] [total-export-seconds]");
        }
        int maxFunctions = args.length > 1 ? Integer.parseInt(args[1]) : 40;
        Pattern filter = Pattern.compile(args.length > 2 ? args[2] : ".*", Pattern.CASE_INSENSITIVE);
        int perFunctionSeconds = args.length > 3 ? Integer.parseInt(args[3]) : 10;
        int totalSeconds = args.length > 4 ? Integer.parseInt(args[4]) : 90;
        if (maxFunctions < 0 || perFunctionSeconds < 1 || totalSeconds < 1) {
            throw new IllegalArgumentException("max-functions must be nonnegative; time limits must be positive");
        }

        Path output = Path.of(args[0]).toAbsolutePath().normalize();
        Files.createDirectories(output.getParent());
        Files.createDirectory(output); // Existing exports must be preserved.
        Path codeDir = Files.createDirectory(output.resolve("functions"));
        long started = System.nanoTime();
        List<Function> candidates = new ArrayList<>();
        int inventoryCount = 0;

        try (BufferedWriter index = newWriter(output.resolve("functions.tsv"))) {
            index.write("address\tname\tbytes\tentry\tthunk\tselected_by_filter\n");
            for (Function fn : currentProgram.getFunctionManager().getFunctions(true)) {
                monitor.checkCancelled();
                String name = fn.getName(true);
                String address = fn.getEntryPoint().toString();
                boolean matched = !fn.isThunk() && (filter.matcher(name).find() || filter.matcher(address).find());
                index.write(address + "\t" + cell(name) + "\t" + fn.getBody().getNumAddresses()
                    + "\t" + entry(fn) + "\t" + fn.isThunk() + "\t" + matched + "\n");
                inventoryCount++;
                if (matched) {
                    candidates.add(fn);
                }
            }
        }

        // Entrypoints first, then larger functions; explicit regex can narrow to a known symbol or address.
        candidates.sort(Comparator.<Function, Boolean>comparing(ExportDecomp::entry).reversed()
            .thenComparing(Comparator.comparingLong((Function fn) -> fn.getBody().getNumAddresses()).reversed())
            .thenComparing(Function::getEntryPoint));

        int attempted = 0;
        int succeeded = 0;
        String stopReason = "all_matching_functions_processed";
        DecompInterface decompiler = new DecompInterface();
        try (BufferedWriter status = newWriter(output.resolve("decompile_status.tsv"))) {
            status.write("address\tname\tstatus\tfile\tdetail\n");
            if (maxFunctions > 0 && !candidates.isEmpty() && !decompiler.openProgram(currentProgram)) {
                throw new IllegalStateException("Cannot initialize decompiler: " + decompiler.getLastMessage());
            }
            for (Function fn : candidates) {
                monitor.checkCancelled();
                if (attempted >= maxFunctions) {
                    stopReason = "function_limit";
                    break;
                }
                long remainingNanos = TimeUnit.SECONDS.toNanos(totalSeconds) - (System.nanoTime() - started);
                long remainingSeconds = TimeUnit.NANOSECONDS.toSeconds(remainingNanos);
                if (remainingSeconds < 1) {
                    stopReason = "time_limit";
                    break;
                }
                int timeout = (int) Math.min(perFunctionSeconds, remainingSeconds);
                attempted++;
                String address = fn.getEntryPoint().toString();
                String name = fn.getName(true);
                DecompileResults result = decompiler.decompileFunction(fn, timeout, monitor);
                if (result.decompileCompleted() && result.getDecompiledFunction() != null) {
                    String filename = String.format("%05d_%s.c", attempted, address.replaceAll("[^A-Za-z0-9_-]", "_"));
                    try (BufferedWriter code = newWriter(codeDir.resolve(filename))) {
                        code.write("/* Ghidra pseudocode: " + cell(name).replace("*/", "* /") + " @ " + address + " */\n");
                        code.write(result.getDecompiledFunction().getC());
                    }
                    status.write(address + "\t" + cell(name) + "\tok\tfunctions/" + filename + "\t\n");
                    succeeded++;
                } else {
                    status.write(address + "\t" + cell(name) + "\tfailed\t\t" + cell(result.getErrorMessage()) + "\n");
                }
                status.flush();
            }
        } finally {
            decompiler.dispose();
        }
        try (BufferedWriter summary = newWriter(output.resolve("summary.txt"))) {
            summary.write("program=" + cell(currentProgram.getName()) + "\n");
            summary.write("executable_sha256=" + cell(currentProgram.getExecutableSHA256()) + "\n");
            summary.write("language=" + currentProgram.getLanguageID() + "\n");
            summary.write("image_base=" + currentProgram.getImageBase() + "\n");
            summary.write("inventory_functions=" + inventoryCount + "\n");
            summary.write("matching_functions=" + candidates.size() + "\n");
            summary.write("attempted=" + attempted + "\nsucceeded=" + succeeded + "\n");
            summary.write("stop_reason=" + stopReason + "\n");
            summary.write("elapsed_seconds=" + TimeUnit.NANOSECONDS.toSeconds(System.nanoTime() - started) + "\n");
        }
        println("ExportDecomp: inventory=" + inventoryCount + ", matches=" + candidates.size()
            + ", attempted=" + attempted + ", succeeded=" + succeeded + ", stop=" + stopReason + ", output=" + output);
    }
}
