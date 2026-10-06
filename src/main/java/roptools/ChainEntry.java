/* RopChainBuilder - defensive/offensive RE tooling for Ghidra 12.x */
package roptools;

import ghidra.program.model.address.Address;

/**
 * One stack-slot in an assembled ROP chain. A slot is either a concrete value
 * (gadget address, resolved symbol/string address, or a user constant) or an
 * unresolved placeholder the operator must fill in (shown with a TODO marker
 * in exports).
 */
public class ChainEntry {

	public enum Kind {
		GADGET,     // address of a gadget
		SYMBOL,     // resolved function/import address (system, mprotect, ...)
		STRINGPTR,  // address of a string found in memory ("/bin/sh")
		VALUE,      // concrete constant supplied by the operator
		PADDING     // filler / junk slot
	}

	private Kind kind;
	private Address address;      // for GADGET/SYMBOL/STRINGPTR when known
	private Long value;           // for VALUE/PADDING; also cached numeric for others
	private String description;   // human comment shown beside the slot
	private boolean resolved;     // false => emitted as a placeholder with TODO

	public ChainEntry(Kind kind, Address address, Long value, String description, boolean resolved) {
		this.kind = kind;
		this.address = address;
		this.value = value;
		this.description = description;
		this.resolved = resolved;
	}

	public static ChainEntry gadget(Gadget g) {
		return new ChainEntry(Kind.GADGET, g.getAddress(), g.getAddress().getOffset(),
			g.getText(), true);
	}

	public static ChainEntry value(long v, String desc) {
		return new ChainEntry(Kind.VALUE, null, v, desc, true);
	}

	public static ChainEntry padding(long v, String desc) {
		return new ChainEntry(Kind.PADDING, null, v, desc, true);
	}

	public static ChainEntry unresolved(Kind kind, String desc) {
		return new ChainEntry(kind, null, null, desc, false);
	}

	public static ChainEntry symbol(Address addr, String desc) {
		return new ChainEntry(Kind.SYMBOL, addr, addr.getOffset(), desc, true);
	}

	public static ChainEntry stringPtr(Address addr, String desc) {
		return new ChainEntry(Kind.STRINGPTR, addr, addr.getOffset(), desc, true);
	}

	public Kind getKind() {
		return kind;
	}

	public Address getAddress() {
		return address;
	}

	public Long getValue() {
		return value;
	}

	public String getDescription() {
		return description;
	}

	public boolean isResolved() {
		return resolved;
	}

	public void setDescription(String description) {
		this.description = description;
	}

	/** Set a concrete constant, marking the slot resolved. */
	public void setConstant(long v) {
		this.value = v;
		this.address = null;
		if (kind == Kind.PADDING) {
			// keep as padding
		}
		else {
			this.kind = Kind.VALUE;
		}
		this.resolved = true;
	}

	/** The numeric word to place on the stack. Placeholder for unresolved slots. */
	public long stackWord(long placeholder) {
		if (!resolved || value == null) {
			return placeholder;
		}
		return value;
	}

	/** Address column text for the table. */
	public String displayWord(int ptrBytes, long placeholder) {
		long w = stackWord(placeholder);
		String hex = Long.toHexString(w);
		int digits = ptrBytes * 2;
		StringBuilder sb = new StringBuilder("0x");
		for (int i = hex.length(); i < digits; i++) {
			sb.append('0');
		}
		sb.append(hex);
		return sb.toString() + (resolved ? "" : "  (TODO)");
	}
}
