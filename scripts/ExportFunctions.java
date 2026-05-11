/* ExportFunctions.java -- Ghidra headless script.
 *
 * Decompiles every function in the current program and writes a single
 * JSON file with one record per function:
 *   {addr, name, size, callees, num_basic_blocks, signature, decomp,
 *    strings, has_syscall, has_strcpy, has_format_string}
 *
 * Args (after -postScript ExportFunctions): outputPath maxFnBytes
 *
 *   ./analyzeHeadless . tmpProj -import bin -postScript ExportFunctions \
 *      /tmp/funcs.json 65536
 *
 * The Python copilot reads this JSON, ranks/feeds it to the LLM, and
 * later calls ApplyAnnotations.java to write comments back.
 *
 *@category LLMCopilot
 */
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.data.StringDataInstance;
import ghidra.program.util.DefinedDataIterator;

import java.io.BufferedWriter;
import java.io.FileWriter;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.Iterator;
import java.util.List;
import java.util.Set;

public class ExportFunctions extends GhidraScript {

    private static final String[] DANGER_FUNCS = {
        "strcpy", "strcat", "sprintf", "gets", "scanf", "system",
        "popen", "execve", "exec", "memcpy", "alloca"
    };
    private static final String[] FORMAT_FUNCS = {
        "printf", "fprintf", "sprintf", "snprintf", "vprintf"
    };
    private static final String[] SYSCALL_HINTS = {
        "syscall", "int 0x80", "int     0x80", "svc"
    };

    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 1) {
            println("usage: ExportFunctions <outputPath> [maxFnBytes]");
            return;
        }
        String outputPath = args[0];
        int maxFnBytes = (args.length >= 2) ? Integer.parseInt(args[1]) : 65536;

        DecompInterface decomp = new DecompInterface();
        DecompileOptions opts = new DecompileOptions();
        decomp.setOptions(opts);
        decomp.openProgram(currentProgram);

        BufferedWriter out = new BufferedWriter(new FileWriter(outputPath));
        out.write("[");
        boolean first = true;
        FunctionIterator funcs = currentProgram.getFunctionManager().getFunctions(true);

        while (funcs.hasNext()) {
            if (monitor.isCancelled()) break;
            Function fn = funcs.next();
            if (fn.isExternal() || fn.isThunk()) continue;
            long size = fn.getBody().getNumAddresses();
            if (size > maxFnBytes) continue;

            String name = fn.getName();
            String addr = fn.getEntryPoint().toString();
            String sig = safe(fn.getPrototypeString(false, false));

            // Callees by name
            Set<String> callees = new HashSet<>();
            for (Function c : fn.getCalledFunctions(monitor)) {
                callees.add(c.getName());
            }
            // Strings referenced inside the body
            Set<String> strings = new HashSet<>();
            // Walk instructions for syscall hints
            boolean hasSyscall = false;
            int blocks = 0;
            Iterator<Instruction> insns = currentProgram.getListing()
                .getInstructions(fn.getBody(), true);
            int insnCount = 0;
            while (insns.hasNext()) {
                Instruction in = insns.next();
                insnCount++;
                String mn = in.toString().toLowerCase();
                for (String h : SYSCALL_HINTS) {
                    if (mn.contains(h)) { hasSyscall = true; break; }
                }
                for (Reference ref : in.getReferencesFrom()) {
                    Address ta = ref.getToAddress();
                    if (ta != null) {
                        ghidra.program.model.listing.Data d =
                            currentProgram.getListing().getDataAt(ta);
                        if (d != null && d.hasStringValue()) {
                            String s = d.getDefaultValueRepresentation();
                            if (s != null && s.length() > 1 && s.length() < 256)
                                strings.add(s);
                        }
                    }
                }
            }
            blocks = Math.max(1, insnCount / 8);

            boolean hasDanger = false;
            for (String c : callees) {
                String lc = c.toLowerCase();
                for (String d : DANGER_FUNCS) if (lc.equals(d)) hasDanger = true;
            }
            boolean hasFormat = false;
            for (String c : callees) {
                String lc = c.toLowerCase();
                for (String d : FORMAT_FUNCS) if (lc.equals(d)) hasFormat = true;
            }

            // Decompile (with timeout)
            DecompileResults res = decomp.decompileFunction(fn, 30, monitor);
            String decomp_c;
            if (res != null && res.decompileCompleted()) {
                decomp_c = res.getDecompiledFunction().getC();
            } else {
                decomp_c = "// decompile failed";
            }

            if (!first) out.write(",");
            first = false;
            StringBuilder sb = new StringBuilder(decomp_c.length() + 256);
            sb.append("{");
            sb.append("\"addr\":").append(quote(addr)).append(",");
            sb.append("\"name\":").append(quote(name)).append(",");
            sb.append("\"size\":").append(size).append(",");
            sb.append("\"signature\":").append(quote(sig)).append(",");
            sb.append("\"num_basic_blocks\":").append(blocks).append(",");
            sb.append("\"has_syscall\":").append(hasSyscall).append(",");
            sb.append("\"has_dangerous_call\":").append(hasDanger).append(",");
            sb.append("\"has_format_string\":").append(hasFormat).append(",");
            sb.append("\"callees\":").append(jsonStrings(callees)).append(",");
            sb.append("\"strings\":").append(jsonStrings(strings)).append(",");
            sb.append("\"decomp\":").append(quote(decomp_c));
            sb.append("}");
            out.write(sb.toString());
            out.write("\n");
        }

        out.write("]");
        out.close();
        decomp.dispose();
        println("Wrote " + outputPath);
    }

    private static String safe(String s) {
        if (s == null) return "";
        return s;
    }
    private static String quote(String s) {
        if (s == null) return "\"\"";
        StringBuilder sb = new StringBuilder(s.length() + 16);
        sb.append('"');
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"':  sb.append("\\\""); break;
                case '\\': sb.append("\\\\"); break;
                case '\n': sb.append("\\n"); break;
                case '\r': sb.append("\\r"); break;
                case '\t': sb.append("\\t"); break;
                case '\b': sb.append("\\b"); break;
                case '\f': sb.append("\\f"); break;
                default:
                    if (c < 0x20) sb.append(String.format("\\u%04x", (int) c));
                    else sb.append(c);
            }
        }
        sb.append('"');
        return sb.toString();
    }
    private static String jsonStrings(Set<String> set) {
        List<String> sorted = new ArrayList<>(set);
        java.util.Collections.sort(sorted);
        StringBuilder sb = new StringBuilder();
        sb.append("[");
        boolean first = true;
        for (String s : sorted) {
            if (!first) sb.append(",");
            first = false;
            sb.append(quote(s));
        }
        sb.append("]");
        return sb.toString();
    }
}
