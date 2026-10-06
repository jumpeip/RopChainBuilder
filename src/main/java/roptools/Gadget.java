/* RopChainBuilder - defensive/offensive RE tooling for Ghidra 12.x */
package roptools;

import java.util.EnumSet;
import java.util.StringJoiner;

import ghidra.program.model.address.Address;

/**
 * An immutable ROP/JOP gadget: a short straight-line instruction sequence that
 * ends in a transfer-of-control instruction usable in a chain (ret, retf,
 * syscall, int 0x80, sysenter).
 */
public class Gadget implements Comparable<Gadget> {

	private final Address address;
	private final String text;              // normalized, e.g. "POP RDI ; RET"
	private final int instructionCount;
	private final int byteLength;
	private final EnumSet<GadgetTag> tags;

	public Gadget(Address address, String text, int instructionCount, int byteLength,
			EnumSet<GadgetTag> tags) {
		this.address = address;
		this.text = text;
		this.instructionCount = instructionCount;
		this.byteLength = byteLength;
		this.tags = tags;
	}

	public Address getAddress() {
		return address;
	}

	public String getText() {
		return text;
	}

	public int getInstructionCount() {
		return instructionCount;
	}

	public int getByteLength() {
		return byteLength;
	}

	public EnumSet<GadgetTag> getTags() {
		return tags;
	}

	public boolean hasTag(GadgetTag tag) {
		return tags.contains(tag);
	}

	public String getTagString() {
		StringJoiner sj = new StringJoiner(", ");
		for (GadgetTag t : tags) {
			sj.add(t.label());
		}
		return sj.toString();
	}

	@Override
	public String toString() {
		return address + ": " + text;
	}

	@Override
	public int compareTo(Gadget o) {
		// Shorter (fewer instructions) gadgets first, then by address. Shorter
		// gadgets are generally cleaner and preferred by the template matcher.
		int c = Integer.compare(instructionCount, o.instructionCount);
		if (c != 0) {
			return c;
		}
		return address.compareTo(o.address);
	}

	@Override
	public boolean equals(Object o) {
		if (this == o) {
			return true;
		}
		if (!(o instanceof Gadget)) {
			return false;
		}
		return address.equals(((Gadget) o).address);
	}

	@Override
	public int hashCode() {
		return address.hashCode();
	}
}
