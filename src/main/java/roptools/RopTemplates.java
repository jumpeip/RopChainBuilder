/* RopChainBuilder - defensive/offensive RE tooling for Ghidra 12.x */
package roptools;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.function.Predicate;

import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolIterator;
import ghidra.program.model.symbol.SymbolTable;
import ghidra.util.task.TaskMonitor;

/**
 * Produces prebuilt ROP chain skeletons for the canonical targets (execve,
 * mprotect/VirtualProtect/VirtualAlloc, system/WinExec) and auto-fills what can
 * be read from the program: matching gadgets, imported symbols, the "/bin/sh"
 * string. Runtime-dependent values (buffer addresses, lengths, leaked bases)
 * stay as clearly marked TODO slots so the operator fills them in.
 *
 * Each template is expressed declaratively as a short list of steps that a
 * single resolver turns into {@link ChainEntry} rows.
 */
public class RopTemplates {

	public static class TemplateInfo {
		public final String id;
		public final String label;

		public TemplateInfo(String id, String label) {
			this.id = id;
			this.label = label;
		}

		@Override
		public String toString() {
			return label;
		}
	}

	public static class Result {
		public final List<ChainEntry> entries = new ArrayList<>();
		public final List<String> warnings = new ArrayList<>();
	}

	public static List<TemplateInfo> catalog() {
		List<TemplateInfo> l = new ArrayList<>();
		l.add(new TemplateInfo("execve_x64", "Linux x64: execve(\"/bin/sh\",0,0) via syscall"));
		l.add(new TemplateInfo("execve_x86", "Linux x86: execve(\"/bin/sh\",0,0) via int 0x80"));
		l.add(new TemplateInfo("mprotect_x64", "Linux x64: mprotect(region, len, RWX) via syscall"));
		l.add(new TemplateInfo("mprotect_x86", "Linux x86: mprotect(region, len, RWX) via int 0x80"));
		l.add(new TemplateInfo("system_x64", "Linux x64: system(\"/bin/sh\") ret-to-libc"));
		l.add(new TemplateInfo("system_x86", "Linux x86: system(\"/bin/sh\") ret-to-libc"));
		l.add(new TemplateInfo("virtualprotect_x64", "Windows x64: VirtualProtect(region, len, RWX, pOld)"));
		l.add(new TemplateInfo("virtualprotect_x86", "Windows x86: VirtualProtect(region, len, 0x40, pOld)"));
		l.add(new TemplateInfo("virtualalloc_x64", "Windows x64: VirtualAlloc(0, len, COMMIT|RESERVE, RWX)"));
		l.add(new TemplateInfo("virtualalloc_x86", "Windows x86: VirtualAlloc(0, len, COMMIT|RESERVE, RWX) + copy stub"));
		l.add(new TemplateInfo("winexec_x86", "Windows x86: WinExec(cmd, SW_SHOW)"));
		return l;
	}

	private final Program program;
	private final List<Gadget> gadgets; // sorted shortest-first

	public RopTemplates(Program program, List<Gadget> gadgets) {
		this.program = program;
		this.gadgets = new ArrayList<>(gadgets);
		Collections.sort(this.gadgets);
	}

	public Result build(String id) {
		Result r = new Result();
		boolean is64 = program.getDefaultPointerSize() == 8;
		if (id.endsWith("_x64") != is64) {
			r.warnings.add("Program is " + (is64 ? "64-bit" : "32-bit")
				+ " but template is " + (id.endsWith("_x64") ? "64-bit" : "32-bit")
				+ "; gadget matches may be empty.");
		}

		switch (id) {
			case "execve_x64":
				popArg(r, "RDI", strPtrArg("/bin/sh", "RDI = &\"/bin/sh\""));
				popArg(r, "RSI", val(0, "RSI = 0 (argv)"));
				popArg(r, "RDX", val(0, "RDX = 0 (envp)"));
				popArg(r, "RAX", val(59, "RAX = 59 (SYS_execve)"));
				syscall64(r);
				break;
			case "execve_x86":
				popArg(r, "EAX", val(11, "EAX = 11 (SYS_execve)"));
				popArg(r, "EBX", strPtrArg("/bin/sh", "EBX = &\"/bin/sh\""));
				popArg(r, "ECX", val(0, "ECX = 0 (argv)"));
				popArg(r, "EDX", val(0, "EDX = 0 (envp)"));
				int80(r);
				break;
			case "mprotect_x64":
				popArg(r, "RDI", todoA("RDI = page-aligned region to mark RWX"));
				popArg(r, "RSI", todoA("RSI = length"));
				popArg(r, "RDX", val(7, "RDX = 7 (RWX)"));
				popArg(r, "RAX", val(10, "RAX = 10 (SYS_mprotect)"));
				syscall64(r);
				r.entries.add(todo("return -> payload in the RWX region"));
				break;
			case "mprotect_x86":
				popArg(r, "EAX", val(125, "EAX = 125 (SYS_mprotect)"));
				popArg(r, "EBX", todoA("EBX = page-aligned region"));
				popArg(r, "ECX", todoA("ECX = length"));
				popArg(r, "EDX", val(7, "EDX = 7 (RWX)"));
				int80(r);
				r.entries.add(todo("return -> payload in the RWX region"));
				break;
			case "system_x64":
				alignRet(r);
				popArg(r, "RDI", strPtrArg("/bin/sh", "RDI = &\"/bin/sh\""));
				callSym(r, "system", "system()");
				break;
			case "system_x86":
				callSym(r, "system", "system()");
				r.entries.add(ChainEntry.padding(0x41414141L, "fake return (e.g. exit or junk)"));
				r.entries.add(strPtrArg("/bin/sh", "arg1 = &\"/bin/sh\"").toEntry(this, r));
				break;
			case "virtualprotect_x64":
				popArg(r, "RCX", todoA("RCX = lpAddress"));
				popArg(r, "RDX", todoA("RDX = dwSize"));
				popArg(r, "R8", val(0x40, "R8 = 0x40 (PAGE_EXECUTE_READWRITE)"));
				popArg(r, "R9", todoA("R9 = lpflOldProtect (writable 4 bytes)"));
				callSym(r, "VirtualProtect", "VirtualProtect");
				r.entries.add(todo("return -> payload; reserve 32B shadow space"));
				break;
			case "virtualprotect_x86":
				callSym(r, "VirtualProtect", "VirtualProtect (stdcall)");
				r.entries.add(todo("return after VirtualProtect -> payload"));
				r.entries.add(todo("arg1 lpAddress"));
				r.entries.add(todo("arg2 dwSize"));
				r.entries.add(ChainEntry.value(0x40, "arg3 flNewProtect = 0x40 (RWX)"));
				r.entries.add(todo("arg4 lpflOldProtect (writable)"));
				break;
			case "virtualalloc_x64":
				popArg(r, "RCX", val(0, "RCX = lpAddress = 0"));
				popArg(r, "RDX", todoA("RDX = dwSize"));
				popArg(r, "R8", val(0x3000, "R8 = 0x3000 (MEM_COMMIT|MEM_RESERVE)"));
				popArg(r, "R9", val(0x40, "R9 = 0x40 (RWX)"));
				callSym(r, "VirtualAlloc", "VirtualAlloc");
				r.entries.add(todo("return -> copy payload into RAX, then jump"));
				break;
			case "virtualalloc_x86":
				// stdcall: args sit on the stack after the return address.
				callSym(r, "VirtualAlloc", "VirtualAlloc (stdcall)");
				r.entries.add(todo("return after VirtualAlloc -> copy stub: move shellcode into EAX, then jmp EAX"));
				r.entries.add(ChainEntry.value(0, "arg1 lpAddress = 0 (OS chooses)"));
				r.entries.add(todo("arg2 dwSize"));
				r.entries.add(ChainEntry.value(0x3000, "arg3 flAllocationType = 0x3000 (MEM_COMMIT|MEM_RESERVE)"));
				r.entries.add(ChainEntry.value(0x40, "arg4 flProtect = 0x40 (RWX)"));
				r.warnings.add("x86 VirtualAlloc returns the new RWX region in EAX; you still need a second stage to copy shellcode there and jump to it. On x86, VirtualProtect is usually simpler (marks your existing buffer executable in place).");
				break;
			case "winexec_x86":
				callSym(r, "WinExec", "WinExec (stdcall)");
				r.entries.add(ChainEntry.padding(0x41414141L, "return after WinExec"));
				r.entries.add(strPtrArg("cmd", "arg1 lpCmdLine").toEntry(this, r));
				r.entries.add(ChainEntry.value(5, "arg2 uCmdShow = SW_SHOW"));
				break;
			default:
				r.warnings.add("Unknown template id: " + id);
		}
		return r;
	}

	// ---- step helpers -------------------------------------------------------

	/** An argument value to be placed on the stack after a pop gadget. */
	private static final class Arg {
		final Long constant;      // non-null => constant value
		final String stringNeed;  // non-null => resolve this string's address
		final String label;
		Arg(Long constant, String stringNeed, String label) {
			this.constant = constant;
			this.stringNeed = stringNeed;
			this.label = label;
		}
		ChainEntry toEntry(RopTemplates t, Result r) {
			if (constant != null) {
				return ChainEntry.value(constant, label);
			}
			if (stringNeed != null) {
				Address a = t.findString(stringNeed);
				if (a == null) {
					r.warnings.add("\"" + stringNeed + "\" not found in memory; supply its address.");
					return ChainEntry.unresolved(ChainEntry.Kind.STRINGPTR, label + " (TODO)");
				}
				return ChainEntry.stringPtr(a, label);
			}
			return ChainEntry.unresolved(ChainEntry.Kind.VALUE, label + " (TODO)");
		}
	}

	private Arg val(long v, String label) {
		return new Arg(v, null, label);
	}

	private Arg strPtrArg(String s, String label) {
		return new Arg(null, s, label);
	}

	/** A TODO argument (for use after a pop gadget). */
	private Arg todoA(String label) {
		return new Arg(null, null, label);
	}

	/** A TODO standalone chain slot. */
	private ChainEntry todo(String label) {
		return ChainEntry.unresolved(ChainEntry.Kind.VALUE, label + " (TODO)");
	}

	private void popArg(Result r, String reg, Arg arg) {
		Gadget g = findPop(reg);
		if (g != null) {
			r.entries.add(ChainEntry.gadget(g));
		}
		else {
			r.entries.add(ChainEntry.unresolved(ChainEntry.Kind.GADGET, "NEED: pop " + reg + " ; ret"));
			r.warnings.add("No 'pop " + reg + "' gadget found; chain is incomplete for " + reg + ".");
		}
		r.entries.add(arg.toEntry(this, r));
	}

	private void callSym(Result r, String name, String label) {
		Address a = findCallable(name);
		if (a != null) {
			r.entries.add(ChainEntry.symbol(a, label));
		}
		else {
			r.entries.add(ChainEntry.unresolved(ChainEntry.Kind.SYMBOL, label + " address (TODO)"));
			r.warnings.add("No '" + name + "' symbol/import in this binary; resolve it manually (e.g. from a leak).");
		}
	}

	private void syscall64(Result r) {
		Gadget g = best(t -> t.equals("SYSCALL") || t.equals("SYSCALL ; RET") || t.endsWith("; SYSCALL"));
		if (g == null) {
			g = best(t -> t.contains("SYSCALL"));
		}
		addGadgetOrNeed(r, g, "NEED: syscall gadget (enable syscall terminators, re-scan)");
	}

	private void int80(Result r) {
		Gadget g = best(t -> t.equals("INT 0X80") || t.endsWith("; INT 0X80"));
		addGadgetOrNeed(r, g, "NEED: int 0x80 gadget (enable syscall terminators, re-scan)");
	}

	private void alignRet(Result r) {
		Address ret = findBareRet();
		if (ret != null) {
			r.entries.add(ChainEntry.symbol(ret, "ret (16-byte stack align)"));
		}
		else {
			r.entries.add(ChainEntry.unresolved(ChainEntry.Kind.GADGET, "optional: bare 'ret' for stack alignment"));
		}
	}

	private void addGadgetOrNeed(Result r, Gadget g, String need) {
		if (g != null) {
			r.entries.add(ChainEntry.gadget(g));
		}
		else {
			r.entries.add(ChainEntry.unresolved(ChainEntry.Kind.GADGET, need));
			r.warnings.add(need);
		}
	}

	// ---- resolution ---------------------------------------------------------

	/** Best (shortest) "pop <reg>" gadget that ends in ret and is not a pivot. */
	private Gadget findPop(String reg) {
		String exact = "POP " + reg + " ; RET";
		Gadget g = best(t -> t.equals(exact));
		if (g != null) {
			return g;
		}
		return best(t -> t.startsWith("POP " + reg + " ")
			&& t.endsWith("RET")
			&& !t.contains("POP ESP") && !t.contains("POP RSP") && !t.contains("POP SP"));
	}

	private Gadget best(Predicate<String> pred) {
		for (Gadget g : gadgets) { // already shortest-first
			if (pred.test(g.getText())) {
				return g;
			}
		}
		return null;
	}

	private Address findString(String s) {
		Memory mem = program.getMemory();
		Address start = program.getMinAddress();
		if (start == null) {
			return null;
		}
		byte[][] pats = {
			(s + "\0").getBytes(StandardCharsets.US_ASCII),
			s.getBytes(StandardCharsets.US_ASCII)
		};
		for (byte[] pat : pats) {
			byte[] mask = new byte[pat.length];
			for (int i = 0; i < mask.length; i++) {
				mask[i] = (byte) 0xFF;
			}
			try {
				Address a = mem.findBytes(start, pat, mask, true, TaskMonitor.DUMMY);
				if (a != null) {
					return a;
				}
			}
			catch (Exception e) {
				// keep trying other pattern
			}
		}
		return null;
	}

	private Address findBareRet() {
		Memory mem = program.getMemory();
		byte[] pat = { (byte) 0xC3 };
		byte[] mask = { (byte) 0xFF };
		for (MemoryBlock b : mem.getBlocks()) {
			if (!b.isExecute() || !b.isInitialized()) {
				continue;
			}
			try {
				Address a = mem.findBytes(b.getStart(), b.getEnd(), pat, mask, true, TaskMonitor.DUMMY);
				if (a != null) {
					return a;
				}
			}
			catch (Exception e) {
				// try next block
			}
		}
		return null;
	}

	/** Address you can actually transfer control to for a named function/import. */
	private Address findCallable(String name) {
		List<Address> cands = new ArrayList<>();
		SymbolTable st = program.getSymbolTable();
		SymbolIterator it = st.getSymbols(name);
		while (it.hasNext()) {
			Symbol s = it.next();
			if (s.getAddress() != null) {
				cands.add(s.getAddress());
			}
		}
		FunctionManager fm = program.getFunctionManager();
		for (Function f : fm.getFunctions(true)) {
			if (f.getName().equals(name) && f.getEntryPoint() != null) {
				cands.add(f.getEntryPoint());
			}
		}
		Memory mem = program.getMemory();
		Address any = null;
		for (Address a : cands) {
			if (a == null) {
				continue;
			}
			if (any == null) {
				any = a;
			}
			if (a.isMemoryAddress() && mem.contains(a)) {
				return a; // prefer a real in-memory (PLT/IAT/thunk) address
			}
		}
		return any;
	}
}
