/* RopChainBuilder - defensive/offensive RE tooling for Ghidra 12.x */
package roptools;

import java.util.ArrayList;
import java.util.EnumSet;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

import ghidra.app.util.PseudoDisassembler;
import ghidra.app.util.PseudoInstruction;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.FlowType;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolTable;
import ghidra.util.task.TaskMonitor;

/**
 * Finds ROP/JOP/COP gadgets by locating candidate terminator instructions in
 * executable memory and expanding backwards, disassembling forward with a
 * {@link PseudoDisassembler} (which never mutates the program listing).
 *
 * Terminators recognized:
 *   - ret / retf / ret imm16                       (ROP)
 *   - syscall / sysenter / int 0x80 (optional)     (direct-syscall ROP)
 *   - jmp reg / jmp [reg] (computed, optional)      (JOP)
 *   - call reg / call [reg] (computed, optional)    (COP; call [IAT] = API_CALL)
 *
 * Works for x86 (32-bit) and x86-64 because the PseudoDisassembler uses the
 * program's own language/context, and JOP/COP detection uses Ghidra's computed
 * flow-type analysis rather than opcode guessing.
 */
public class GadgetFinder {

	/** Hard cap so a pathological binary can't exhaust memory. */
	private static final int MAX_GADGETS = 250_000;

	private final Program program;
	private final SymbolTable symbolTable;
	private final int maxInstructions;
	private final int maxLookbackBytes;
	private final boolean includeSyscallTerminators;
	private final boolean includeJopCop;

	public GadgetFinder(Program program, int maxInstructions, boolean includeSyscallTerminators,
			boolean includeJopCop) {
		this.program = program;
		this.symbolTable = program.getSymbolTable();
		this.maxInstructions = Math.max(1, maxInstructions);
		this.maxLookbackBytes = Math.min(this.maxInstructions * 8 + 8, 48);
		this.includeSyscallTerminators = includeSyscallTerminators;
		this.includeJopCop = includeJopCop;
	}

	public List<Gadget> find(TaskMonitor monitor) throws Exception {
		List<Gadget> gadgets = new ArrayList<>();
		Set<Address> seenStarts = new HashSet<>();
		Memory mem = program.getMemory();
		PseudoDisassembler pdis = new PseudoDisassembler(program);

		List<MemoryBlock> blocks = new ArrayList<>();
		long totalBytes = 0;
		for (MemoryBlock b : mem.getBlocks()) {
			if (b.isExecute() && b.isInitialized()) {
				blocks.add(b);
				totalBytes += b.getSize();
			}
		}
		if (monitor != null) {
			monitor.initialize(totalBytes <= 0 ? 1 : totalBytes);
			monitor.setMessage("Scanning executable memory for gadgets...");
		}

		for (MemoryBlock block : blocks) {
			if (monitor != null && monitor.isCancelled()) {
				break;
			}
			scanBlock(block, mem, pdis, gadgets, seenStarts, monitor);
			if (gadgets.size() >= MAX_GADGETS) {
				break;
			}
		}
		return gadgets;
	}

	private void scanBlock(MemoryBlock block, Memory mem, PseudoDisassembler pdis,
			List<Gadget> gadgets, Set<Address> seenStarts, TaskMonitor monitor) throws Exception {

		Address blockStart = block.getStart();
		long size = block.getSize();
		final int CHUNK = 1 << 20;
		byte[] buf = new byte[(int) Math.min(size, CHUNK)];

		long pos = 0;
		while (pos < size) {
			if (monitor != null && monitor.isCancelled()) {
				return;
			}
			int want = (int) Math.min(CHUNK, size - pos);
			int got;
			try {
				got = mem.getBytes(blockStart.add(pos), buf, 0, want);
			}
			catch (Exception e) {
				pos += want;
				continue;
			}
			if (got <= 0) {
				pos += want;
				continue;
			}

			for (int i = 0; i < got; i++) {
				if (!isTerminatorCandidate(buf, i, got)) {
					continue;
				}
				long termOffset = pos + i;
				expandBackward(blockStart, termOffset, pdis, gadgets, seenStarts);
				if (gadgets.size() >= MAX_GADGETS) {
					return;
				}
			}

			pos += got;
			if (monitor != null) {
				monitor.incrementProgress(got);
			}
		}
	}

	/**
	 * Cheap pre-filter: do the bytes at buf[i] possibly begin a terminator
	 * instruction? The real identity/length is decided later by disassembly.
	 */
	private boolean isTerminatorCandidate(byte[] buf, int i, int limit) {
		int b0 = buf[i] & 0xFF;
		switch (b0) {
			case 0xC3: // ret
			case 0xCB: // retf
			case 0xC2: // ret imm16
			case 0xCA: // retf imm16
				return true;
			default:
				break;
		}
		if (includeSyscallTerminators) {
			if (b0 == 0xCD && i + 1 < limit && (buf[i + 1] & 0xFF) == 0x80) {
				return true; // int 0x80
			}
			if (b0 == 0x0F && i + 1 < limit) {
				int b1 = buf[i + 1] & 0xFF;
				if (b1 == 0x05 || b1 == 0x34) {
					return true; // syscall / sysenter
				}
			}
		}
		if (includeJopCop && b0 == 0xFF && i + 1 < limit) {
			int reg = (buf[i + 1] >> 3) & 0x7; // ModRM reg field: /2 call, /3 callf, /4 jmp, /5 jmpf
			if (reg == 2 || reg == 3 || reg == 4 || reg == 5) {
				return true;
			}
		}
		return false;
	}

	private void expandBackward(Address blockStart, long termOffset, PseudoDisassembler pdis,
			List<Gadget> gadgets, Set<Address> seenStarts) {

		long minStart = Math.max(0, termOffset - maxLookbackBytes);
		for (long s = termOffset; s >= minStart; s--) {
			Address startAddr;
			try {
				startAddr = blockStart.add(s);
			}
			catch (Exception e) {
				continue;
			}
			if (seenStarts.contains(startAddr)) {
				continue;
			}
			List<PseudoInstruction> insns = tryDecodeGadget(startAddr, blockStart, termOffset, pdis);
			if (insns == null) {
				continue;
			}
			seenStarts.add(startAddr);
			Gadget g = buildGadget(insns);
			if (g != null) {
				gadgets.add(g);
				if (gadgets.size() >= MAX_GADGETS) {
					return;
				}
			}
		}
	}

	private List<PseudoInstruction> tryDecodeGadget(Address startAddr, Address blockStart,
			long termOffset, PseudoDisassembler pdis) {

		List<PseudoInstruction> insns = new ArrayList<>();
		Address cur = startAddr;
		long curOff = startAddr.subtract(blockStart);

		while (insns.size() < maxInstructions) {
			if (curOff > termOffset) {
				return null;
			}
			PseudoInstruction pi;
			try {
				pi = pdis.disassemble(cur);
			}
			catch (Exception e) {
				return null;
			}
			if (pi == null) {
				return null;
			}
			int len = pi.getLength();
			if (len <= 0) {
				return null;
			}
			String mnem = pi.getMnemonicString();
			FlowType flow = safeFlow(pi);

			if (isTerminator(pi, mnem, flow)) {
				if (curOff == termOffset) {
					insns.add(pi);
					// A lone "ret"/"retf" is not a useful gadget; lone syscall/jmp/call are.
					if (insns.size() == 1 && (mnem.equalsIgnoreCase("RET")
							|| mnem.equalsIgnoreCase("RETF"))) {
						return null;
					}
					return insns;
				}
				return null; // earlier terminator; belongs to another candidate
			}

			if (isDisallowedMid(mnem, flow)) {
				return null;
			}

			insns.add(pi);
			curOff += len;
			try {
				cur = cur.add(len);
			}
			catch (Exception e) {
				return null;
			}
		}
		return null;
	}

	private FlowType safeFlow(PseudoInstruction pi) {
		try {
			return pi.getFlowType();
		}
		catch (Exception e) {
			return null;
		}
	}

	private boolean isTerminator(PseudoInstruction pi, String mnem, FlowType flow) {
		if (mnem.equalsIgnoreCase("RET") || mnem.equalsIgnoreCase("RETF")) {
			return true;
		}
		if (includeSyscallTerminators) {
			if (mnem.equalsIgnoreCase("SYSCALL") || mnem.equalsIgnoreCase("SYSENTER")) {
				return true;
			}
			if (mnem.equalsIgnoreCase("INT")) {
				String op = safeOperand(pi, 0);
				return op != null && (op.equalsIgnoreCase("0x80") || op.equals("80"));
			}
		}
		if (includeJopCop && flow != null && flow.isComputed()
				&& (flow.isJump() || flow.isCall())) {
			return true; // jmp reg/[reg] (JOP) or call reg/[reg] (COP)
		}
		return false;
	}

	/** Any control flow appearing mid-gadget (that isn't our terminator) kills it. */
	private boolean isDisallowedMid(String mnem, FlowType flow) {
		if (flow != null && (flow.isCall() || flow.isJump())) {
			return true;
		}
		String m = mnem.toUpperCase();
		if (m.equals("INT") || m.equals("INT3") || m.equals("INT1") || m.equals("INTO")
				|| m.startsWith("IRET") || m.equals("HLT") || m.startsWith("UD")) {
			return true;
		}
		return false;
	}

	private String safeOperand(PseudoInstruction pi, int index) {
		try {
			if (index < pi.getNumOperands()) {
				return pi.getDefaultOperandRepresentation(index);
			}
		}
		catch (Exception e) {
			// fall through
		}
		return null;
	}

	private Gadget buildGadget(List<PseudoInstruction> insns) {
		if (insns.isEmpty()) {
			return null;
		}
		StringBuilder text = new StringBuilder();
		EnumSet<GadgetTag> tags = EnumSet.noneOf(GadgetTag.class);
		int byteLen = 0;

		for (int i = 0; i < insns.size(); i++) {
			PseudoInstruction pi = insns.get(i);
			byteLen += pi.getLength();
			if (i > 0) {
				text.append(" ; ");
			}
			text.append(render(pi));
			classify(pi, tags);
		}

		// If the gadget ends in an indirect call/jmp through memory, try to
		// resolve the imported API it targets and promote it to API_CALL.
		PseudoInstruction last = insns.get(insns.size() - 1);
		if (tags.contains(GadgetTag.COP) || tags.contains(GadgetTag.JOP)) {
			String op0 = up(safeOperand(last, 0));
			if (op0 != null && op0.contains("[")) {
				String name = resolveCallTargetName(last);
				if (name != null) {
					tags.add(GadgetTag.API_CALL);
					text.append("   -> ").append(name);
				}
			}
		}

		Address addr = insns.get(0).getAddress();
		return new Gadget(addr, text.toString(), insns.size(), byteLen, tags);
	}

	/** Resolve an imported function name for an indirect call/jmp (IAT/GOT slot). */
	private String resolveCallTargetName(PseudoInstruction pi) {
		try {
			for (Reference ref : pi.getReferencesFrom()) {
				Address to = ref.getToAddress();
				if (to != null) {
					Symbol s = symbolTable.getPrimarySymbol(to);
					if (s != null && !s.getName().startsWith("DAT_") && !s.getName().startsWith("LAB_")) {
						return s.getName();
					}
				}
			}
		}
		catch (Exception e) {
			// referencesFrom may be unsupported on a pseudo-instruction; fall through
		}
		try {
			int n = pi.getNumOperands();
			for (int i = 0; i < n; i++) {
				for (Object o : pi.getOpObjects(i)) {
					if (o instanceof Address) {
						Symbol s = symbolTable.getPrimarySymbol((Address) o);
						if (s != null && !s.getName().startsWith("DAT_")
								&& !s.getName().startsWith("LAB_")) {
							return s.getName();
						}
					}
				}
			}
		}
		catch (Exception e) {
			// fall through
		}
		return null;
	}

	private String render(PseudoInstruction pi) {
		StringBuilder sb = new StringBuilder(pi.getMnemonicString());
		int n;
		try {
			n = pi.getNumOperands();
		}
		catch (Exception e) {
			n = 0;
		}
		for (int i = 0; i < n; i++) {
			sb.append(i == 0 ? " " : ",");
			String op = safeOperand(pi, i);
			sb.append(op == null ? "?" : op);
		}
		return sb.toString().toUpperCase().replaceAll("\\s+", " ").trim();
	}

	private void classify(PseudoInstruction pi, EnumSet<GadgetTag> tags) {
		String mnem = pi.getMnemonicString().toUpperCase();
		int n;
		try {
			n = pi.getNumOperands();
		}
		catch (Exception e) {
			n = 0;
		}
		String op0 = n > 0 ? up(safeOperand(pi, 0)) : "";
		String op1 = n > 1 ? up(safeOperand(pi, 1)) : "";

		switch (mnem) {
			case "RET":
			case "RETF":
				tags.add(GadgetTag.RET);
				return;
			case "SYSCALL":
			case "SYSENTER":
			case "INT":
				tags.add(GadgetTag.SYSCALL);
				return;
			case "JMP": {
				FlowType f = safeFlow(pi);
				if (f != null && f.isComputed()) {
					tags.add(GadgetTag.JOP);
				}
				return;
			}
			case "CALL": {
				FlowType f = safeFlow(pi);
				if (f != null && f.isComputed()) {
					tags.add(GadgetTag.COP);
				}
				return;
			}
			case "PUSHAD":
			case "PUSHAL":
			case "PUSHA":
				tags.add(GadgetTag.PUSHAD);
				return;
			case "POPAD":
			case "POPAL":
			case "POPA":
				tags.add(GadgetTag.POPAD);
				return;
			case "LEAVE":
				tags.add(GadgetTag.LEAVE);
				tags.add(GadgetTag.STACK_PIVOT);
				return;
			case "POP":
				tags.add(GadgetTag.POP);
				if (isStackPtr(op0)) {
					tags.add(GadgetTag.STACK_PIVOT);
				}
				return;
			case "PUSH":
				if (isStackPtr(op0)) {
					tags.add(GadgetTag.STACK_PIVOT);
				}
				return;
			case "XOR":
			case "SUB":
			case "SBB":
				if (!op0.isEmpty() && op0.equals(op1)) {
					tags.add(GadgetTag.ZERO);
				}
				tags.add(mnem.equals("XOR") ? GadgetTag.LOGIC : GadgetTag.ARITH);
				markMem(op0, op1, tags);
				markPivot(op0, tags);
				return;
			case "AND":
				if (op1.equals("0X0")) {
					tags.add(GadgetTag.ZERO);
				}
				tags.add(GadgetTag.LOGIC);
				markMem(op0, op1, tags);
				markPivot(op0, tags);
				return;
			case "OR":
			case "NOT":
			case "SHL":
			case "SAL":
			case "SHR":
			case "SAR":
			case "ROL":
			case "ROR":
			case "RCL":
			case "RCR":
				tags.add(GadgetTag.LOGIC);
				markMem(op0, op1, tags);
				markPivot(op0, tags);
				return;
			case "ADD":
			case "ADC":
			case "INC":
			case "DEC":
			case "NEG":
			case "MUL":
			case "IMUL":
			case "DIV":
			case "IDIV":
				tags.add(GadgetTag.ARITH);
				markMem(op0, op1, tags);
				markPivot(op0, tags);
				return;
			case "MOV":
			case "MOVZX":
			case "MOVSX":
			case "MOVSXD":
			case "LEA":
			case "XCHG":
				tags.add(GadgetTag.MOV);
				if (mnem.equals("MOV") && op1.equals("0X0")) {
					tags.add(GadgetTag.ZERO);
				}
				markMem(op0, op1, tags);
				markPivot(op0, tags);
				if (mnem.equals("XCHG") && (isStackPtr(op0) || isStackPtr(op1))) {
					tags.add(GadgetTag.STACK_PIVOT);
				}
				return;
			default:
				markPivot(op0, tags);
				return;
		}
	}

	private void markMem(String op0, String op1, EnumSet<GadgetTag> tags) {
		if (op0 != null && op0.contains("[")) {
			tags.add(GadgetTag.WRITE_MEM);
		}
		if (op1 != null && op1.contains("[")) {
			tags.add(GadgetTag.LOAD_MEM);
		}
	}

	private void markPivot(String op0, EnumSet<GadgetTag> tags) {
		if (isStackPtr(op0)) {
			tags.add(GadgetTag.STACK_PIVOT);
		}
	}

	private boolean isStackPtr(String op) {
		if (op == null) {
			return false;
		}
		return op.equals("RSP") || op.equals("ESP") || op.equals("SP");
	}

	private String up(String s) {
		return s == null ? "" : s.toUpperCase();
	}
}
