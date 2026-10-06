/* RopChainBuilder - defensive/offensive RE tooling for Ghidra 12.x */
package roptools;

import docking.ActionContext;
import docking.action.builder.ActionBuilder;
import ghidra.app.CorePluginPackage;
import ghidra.app.plugin.PluginCategoryNames;
import ghidra.app.plugin.ProgramPlugin;
import ghidra.framework.plugintool.PluginInfo;
import ghidra.framework.plugintool.PluginTool;
import ghidra.framework.plugintool.util.PluginStatus;
import ghidra.program.model.listing.Program;

/**
 * Entry point. Adds a "Tools -> ROP Chain Builder" menu item that opens the
 * docked gadget-finder / chain-builder window, and keeps that window pointed at
 * the active program.
 */
//@formatter:off
@PluginInfo(
	status = PluginStatus.STABLE,
	packageName = CorePluginPackage.NAME,
	category = PluginCategoryNames.ANALYSIS,
	shortDescription = "ROP gadget finder and chain builder",
	description = "Finds ret/syscall-terminated ROP gadgets in executable memory, " +
		"classifies them (pop, zero, arithmetic, logic, stack-pivot, write-mem, syscall), " +
		"lets you search raw disassembly, insert prebuilt chain templates (execve, mprotect, " +
		"VirtualProtect/VirtualAlloc, system, WinExec), assemble multi-gadget chains, and " +
		"export to pwntools / C / raw bytes. Supports x86 and x86-64."
)
//@formatter:on
public class RopChainBuilderPlugin extends ProgramPlugin {

	private RopChainBuilderProvider provider;

	public RopChainBuilderPlugin(PluginTool tool) {
		super(tool);
		provider = new RopChainBuilderProvider(tool, getName());
		tool.addComponentProvider(provider, false);
		createActions();
	}

	private void createActions() {
		new ActionBuilder("Show ROP Chain Builder", getName())
			.menuPath("Tools", "ROP Chain Builder")
			.menuGroup("ROP")
			.description("Open the ROP gadget finder and chain builder")
			.onAction((ActionContext c) -> getTool().showComponentProvider(provider, true))
			.enabled(true)
			.buildAndInstall(getTool());
	}

	@Override
	protected void programActivated(Program program) {
		if (provider != null) {
			provider.setProgram(program);
		}
	}

	@Override
	protected void programDeactivated(Program program) {
		if (provider != null) {
			provider.setProgram(null);
		}
	}

	@Override
	protected void dispose() {
		if (provider != null) {
			getTool().removeComponentProvider(provider);
			provider = null;
		}
		super.dispose();
	}
}
