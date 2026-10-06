/* RopChainBuilder - defensive/offensive RE tooling for Ghidra 12.x */
package roptools;

/**
 * Classification tags applied to a gadget. A single gadget may carry several
 * tags (e.g. a "pop rsp ; ret" is both POP and STACK_PIVOT). Used by the GUI
 * category filter and by the template matcher.
 */
public enum GadgetTag {
	POP("pop reg"),
	ZERO("zero reg"),
	ARITH("arithmetic"),
	LOGIC("logic"),
	MOV("mov/lea/xchg"),
	WRITE_MEM("write-what-where"),
	LOAD_MEM("read mem"),
	STACK_PIVOT("stack pivot"),
	PUSHAD("pushad"),
	POPAD("popad"),
	SYSCALL("syscall/int"),
	JOP("jmp reg/[reg]"),
	COP("call reg/[reg]"),
	API_CALL("call [import]"),
	LEAVE("leave"),
	RET("ret-terminated");

	private final String label;

	GadgetTag(String label) {
		this.label = label;
	}

	public String label() {
		return label;
	}

	@Override
	public String toString() {
		return label;
	}
}
