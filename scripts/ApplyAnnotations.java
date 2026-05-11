/* ApplyAnnotations.java -- Ghidra headless script.
 *
 * Reads a JSON file produced by the Python copilot (annotate.py) and
 * for each entry writes a plate comment, optionally renames the
 * function, and adds a bookmark.
 *
 * Input file format: JSON array of objects:
 *   {"addr":"0x401234","name":"old_name","new_name":"parse_packet",
 *    "summary":"...","tags":["UAF","format-string"]}
 *
 * Args: <inputJsonPath>
 *
 *@category LLMCopilot
 */
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.symbol.SourceType;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import java.nio.file.Files;
import java.nio.file.Paths;

public class ApplyAnnotations extends GhidraScript {
    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 1) {
            println("usage: ApplyAnnotations <jsonPath>");
            return;
        }
        String body = new String(Files.readAllBytes(Paths.get(args[0])));
        JsonArray arr = JsonParser.parseString(body).getAsJsonArray();
        int applied = 0;
        for (JsonElement el : arr) {
            JsonObject o = el.getAsJsonObject();
            String addrStr = o.get("addr").getAsString();
            Address addr = currentProgram.getAddressFactory().getAddress(addrStr);
            if (addr == null) continue;
            Function fn = getFunctionAt(addr);
            if (fn == null) continue;

            StringBuilder cmt = new StringBuilder();
            if (o.has("summary")) {
                cmt.append("AI summary: ").append(o.get("summary").getAsString());
            }
            if (o.has("tags")) {
                cmt.append("\nAI bug tags: ");
                JsonArray t = o.getAsJsonArray("tags");
                for (int i = 0; i < t.size(); i++) {
                    cmt.append(t.get(i).getAsString());
                    if (i < t.size() - 1) cmt.append(", ");
                }
            }
            String c = cmt.toString();
            if (c.length() > 0) {
                fn.setComment(c);
                setPlateComment(addr, c);
                createBookmark(addr, "LLMCopilot",
                    o.has("tags") ? o.get("tags").toString() : "summary");
            }
            if (o.has("new_name")) {
                String n = o.get("new_name").getAsString();
                if (n != null && !n.isEmpty() && !n.equals(fn.getName())) {
                    try {
                        fn.setName(n, SourceType.USER_DEFINED);
                    } catch (Exception e) {
                        // collision -- skip
                    }
                }
            }
            applied++;
        }
        println("Applied " + applied + " annotations");
    }
}
