/* RopChainBuilder - defensive/offensive RE tooling for Ghidra 12.x */
package roptools;

import java.awt.BorderLayout;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.Toolkit;
import java.awt.datatransfer.StringSelection;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.io.File;
import java.io.FileWriter;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Pattern;

import javax.swing.BorderFactory;
import javax.swing.BoxLayout;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JComboBox;
import javax.swing.JComponent;
import javax.swing.JFileChooser;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JSpinner;
import javax.swing.JSplitPane;
import javax.swing.JTable;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.ListSelectionModel;
import javax.swing.SpinnerNumberModel;
import javax.swing.SwingUtilities;
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;
import javax.swing.table.AbstractTableModel;

import docking.ComponentProvider;
import docking.WindowPosition;
import ghidra.app.services.GoToService;
import ghidra.framework.plugintool.PluginTool;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Program;
import ghidra.util.Msg;
import ghidra.util.task.Task;
import ghidra.util.task.TaskLauncher;
import ghidra.util.task.TaskMonitor;

/**
 * Docked GUI for the ROP chain builder: scan for gadgets, filter/search them,
 * pull in prebuilt chain templates, assemble a chain slot-by-slot, and export.
 */
public class RopChainBuilderProvider extends ComponentProvider {

	private final PluginTool tool;

	private JPanel mainPanel;
	private Program currentProgram;

	private final List<Gadget> allGadgets = new ArrayList<>();

	private GadgetTableModel gadgetModel;
	private JTable gadgetTable;
	private ChainTableModel chainModel;
	private JTable chainTable;

	private JTextField searchField;
	private JComboBox<String> categoryBox;
	private JComboBox<RopTemplates.TemplateInfo> templateBox;
	private JComboBox<ChainExporter.Format> exportBox;
	private JTextArea exportArea;
	private JSpinner depthSpinner;
	private JCheckBox syscallCheck;
	private JCheckBox jopCheck;
	private JTextField badBytesField;
	private JLabel statusLabel;

	public RopChainBuilderProvider(PluginTool tool, String owner) {
		super(tool, "ROP Chain Builder", owner);
		this.tool = tool;
		buildPanel();
		setTitle("ROP Chain Builder");
		setWindowMenuGroup("ROP");
		setDefaultWindowPosition(WindowPosition.RIGHT);
		setVisible(false);
	}

	public void setProgram(Program program) {
		this.currentProgram = program;
		allGadgets.clear();
		if (gadgetModel != null) {
			gadgetModel.setData(new ArrayList<>());
		}
		if (chainModel != null) {
			chainModel.clear();
		}
		updateStatus();
	}

	@Override
	public JComponent getComponent() {
		return mainPanel;
	}

	// ------------------------------------------------------------------ layout

	private void buildPanel() {
		mainPanel = new JPanel(new BorderLayout());
		mainPanel.setPreferredSize(new Dimension(1050, 650));
		mainPanel.add(buildControls(), BorderLayout.NORTH);

		JSplitPane split = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT,
			buildGadgetPanel(), buildRightPanel());
		split.setResizeWeight(0.52);
		mainPanel.add(split, BorderLayout.CENTER);
	}

	private JComponent buildControls() {
		JPanel p = new JPanel();
		p.setLayout(new BoxLayout(p, BoxLayout.Y_AXIS));

		JPanel row1 = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 4));
		JButton findBtn = new JButton("Find Gadgets");
		findBtn.addActionListener(e -> findGadgets());
		row1.add(findBtn);
		row1.add(new JLabel("Max instrs:"));
		depthSpinner = new JSpinner(new SpinnerNumberModel(5, 1, 20, 1));
		((JSpinner.DefaultEditor) depthSpinner.getEditor()).getTextField().setColumns(2);
		row1.add(depthSpinner);
		syscallCheck = new JCheckBox("Include syscall/int 0x80", true);
		row1.add(syscallCheck);
		jopCheck = new JCheckBox("Include JOP/COP (jmp/call reg)", false);
		row1.add(jopCheck);
		row1.add(new JLabel("   Template:"));
		templateBox = new JComboBox<>();
		for (RopTemplates.TemplateInfo ti : RopTemplates.catalog()) {
			templateBox.addItem(ti);
		}
		templateBox.setPreferredSize(new Dimension(340, 24));
		row1.add(templateBox);
		JButton insertBtn = new JButton("Insert Template");
		insertBtn.addActionListener(e -> insertTemplate());
		row1.add(insertBtn);

		JPanel row2 = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 4));
		row2.add(new JLabel("Search (regex):"));
		searchField = new JTextField(28);
		searchField.getDocument().addDocumentListener(new DocumentListener() {
			public void insertUpdate(DocumentEvent e) {
				applyFilter();
			}

			public void removeUpdate(DocumentEvent e) {
				applyFilter();
			}

			public void changedUpdate(DocumentEvent e) {
				applyFilter();
			}
		});
		row2.add(searchField);
		row2.add(new JLabel("Category:"));
		categoryBox = new JComboBox<>();
		categoryBox.addItem("All");
		for (GadgetTag t : GadgetTag.values()) {
			categoryBox.addItem(t.label());
		}
		categoryBox.addActionListener(e -> applyFilter());
		row2.add(categoryBox);
		row2.add(new JLabel("Bad bytes (hex):"));
		badBytesField = new JTextField("", 10);
		badBytesField.setToolTipText("e.g. 00 0a 0d - hides gadgets whose address contains any of these bytes");
		badBytesField.getDocument().addDocumentListener(new DocumentListener() {
			public void insertUpdate(DocumentEvent e) {
				applyFilter();
			}

			public void removeUpdate(DocumentEvent e) {
				applyFilter();
			}

			public void changedUpdate(DocumentEvent e) {
				applyFilter();
			}
		});
		row2.add(badBytesField);

		p.add(row1);
		p.add(row2);
		return p;
	}

	private JComponent buildGadgetPanel() {
		JPanel p = new JPanel(new BorderLayout());
		p.setBorder(BorderFactory.createTitledBorder("Gadgets"));
		gadgetModel = new GadgetTableModel();
		gadgetTable = new JTable(gadgetModel);
		gadgetTable.setSelectionMode(ListSelectionModel.MULTIPLE_INTERVAL_SELECTION);
		gadgetTable.setAutoResizeMode(JTable.AUTO_RESIZE_OFF);
		gadgetTable.getColumnModel().getColumn(0).setPreferredWidth(130);
		gadgetTable.getColumnModel().getColumn(1).setPreferredWidth(300);
		gadgetTable.getColumnModel().getColumn(2).setPreferredWidth(40);
		gadgetTable.getColumnModel().getColumn(3).setPreferredWidth(50);
		gadgetTable.getColumnModel().getColumn(4).setPreferredWidth(180);
		gadgetTable.addMouseListener(new MouseAdapter() {
			@Override
			public void mouseClicked(MouseEvent e) {
				if (e.getClickCount() == 2) {
					navigateToSelectedGadget();
				}
			}
		});
		p.add(new JScrollPane(gadgetTable), BorderLayout.CENTER);

		JPanel south = new JPanel(new BorderLayout());
		statusLabel = new JLabel("No gadgets. Click \"Find Gadgets\".");
		statusLabel.setBorder(BorderFactory.createEmptyBorder(2, 6, 2, 6));
		south.add(statusLabel, BorderLayout.WEST);
		JButton addBtn = new JButton("Add -> Chain");
		addBtn.addActionListener(e -> addSelectedToChain());
		south.add(addBtn, BorderLayout.EAST);
		p.add(south, BorderLayout.SOUTH);
		return p;
	}

	private JComponent buildRightPanel() {
		JPanel chainPanel = new JPanel(new BorderLayout());
		chainPanel.setBorder(BorderFactory.createTitledBorder("ROP chain (stack order: top = consumed first)"));

		JPanel ops = new JPanel(new FlowLayout(FlowLayout.LEFT, 4, 2));
		addOp(ops, "Up", e -> moveChain(-1));
		addOp(ops, "Down", e -> moveChain(1));
		addOp(ops, "Remove", e -> removeChainSelected());
		addOp(ops, "Edit value", e -> editChainValue());
		addOp(ops, "Add value", e -> addRawValue());
		addOp(ops, "Clear", e -> {
			chainModel.clear();
			refreshExport();
		});
		chainPanel.add(ops, BorderLayout.NORTH);

		chainModel = new ChainTableModel();
		chainTable = new JTable(chainModel);
		chainTable.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
		chainTable.getColumnModel().getColumn(0).setPreferredWidth(30);
		chainTable.getColumnModel().getColumn(1).setPreferredWidth(150);
		chainTable.getColumnModel().getColumn(2).setPreferredWidth(70);
		chainTable.getColumnModel().getColumn(3).setPreferredWidth(320);
		chainTable.addMouseListener(new MouseAdapter() {
			@Override
			public void mouseClicked(MouseEvent e) {
				if (e.getClickCount() == 2) {
					editChainValue();
				}
			}
		});
		chainPanel.add(new JScrollPane(chainTable), BorderLayout.CENTER);

		JPanel exportPanel = new JPanel(new BorderLayout());
		exportPanel.setBorder(BorderFactory.createTitledBorder("Export"));
		JPanel exportTop = new JPanel(new FlowLayout(FlowLayout.LEFT, 4, 2));
		exportBox = new JComboBox<>(ChainExporter.Format.values());
		exportTop.add(new JLabel("Format:"));
		exportTop.add(exportBox);
		exportBox.addActionListener(e -> refreshExport());
		addOp(exportTop, "Generate", e -> refreshExport());
		addOp(exportTop, "Copy", e -> copyExport());
		addOp(exportTop, "Save...", e -> saveExport());
		exportPanel.add(exportTop, BorderLayout.NORTH);
		exportArea = new JTextArea(10, 40);
		exportArea.setEditable(false);
		exportArea.setFont(new java.awt.Font(java.awt.Font.MONOSPACED, java.awt.Font.PLAIN, 12));
		exportPanel.add(new JScrollPane(exportArea), BorderLayout.CENTER);

		JSplitPane v = new JSplitPane(JSplitPane.VERTICAL_SPLIT, chainPanel, exportPanel);
		v.setResizeWeight(0.55);
		return v;
	}

	private void addOp(JPanel parent, String label, java.awt.event.ActionListener l) {
		JButton b = new JButton(label);
		b.addActionListener(l);
		parent.add(b);
	}

	// ----------------------------------------------------------------- actions

	private void findGadgets() {
		if (currentProgram == null) {
			Msg.showInfo(this, mainPanel, "ROP Chain Builder", "Open a program first.");
			return;
		}
		int depth = (Integer) depthSpinner.getValue();
		boolean sys = syscallCheck.isSelected();
		boolean jop = jopCheck.isSelected();
		GadgetFinder finder = new GadgetFinder(currentProgram, depth, sys, jop);
		Task task = new Task("Finding ROP gadgets", true, true, false) {
			@Override
			public void run(TaskMonitor monitor) {
				try {
					List<Gadget> res = finder.find(monitor);
					SwingUtilities.invokeLater(() -> onGadgetsFound(res));
				}
				catch (Exception ex) {
					Msg.showError(this, mainPanel, "ROP Chain Builder",
						"Gadget scan failed: " + ex.getMessage(), ex);
				}
			}
		};
		new TaskLauncher(task, mainPanel);
	}

	private void onGadgetsFound(List<Gadget> res) {
		allGadgets.clear();
		allGadgets.addAll(res);
		applyFilter();
		updateStatus();
	}

	private void applyFilter() {
		String q = searchField == null ? "" : searchField.getText().trim();
		Pattern pat = null;
		if (!q.isEmpty()) {
			try {
				pat = Pattern.compile(q, Pattern.CASE_INSENSITIVE);
			}
			catch (Exception e) {
				pat = Pattern.compile(Pattern.quote(q), Pattern.CASE_INSENSITIVE);
			}
		}
		String cat = (String) categoryBox.getSelectedItem();
		GadgetTag tag = null;
		if (cat != null && !cat.equals("All")) {
			for (GadgetTag t : GadgetTag.values()) {
				if (t.label().equals(cat)) {
					tag = t;
					break;
				}
			}
		}
		Set<Integer> bad = parseBadBytes(badBytesField == null ? "" : badBytesField.getText());
		List<Gadget> filtered = new ArrayList<>();
		for (Gadget g : allGadgets) {
			if (tag != null && !g.hasTag(tag)) {
				continue;
			}
			if (pat != null && !pat.matcher(g.getText()).find()) {
				continue;
			}
			if (!bad.isEmpty() && addressHasBadByte(g.getAddress(), bad)) {
				continue;
			}
			filtered.add(g);
		}
		gadgetModel.setData(filtered);
		updateStatus();
	}

	/** Parse "00 0a 0d" / "000a0d" / "0x00,0x0a" into a set of byte values. */
	private Set<Integer> parseBadBytes(String s) {
		Set<Integer> set = new HashSet<>();
		if (s == null) {
			return set;
		}
		String h = s.toLowerCase().replace("0x", "").replaceAll("[^0-9a-f]", "");
		for (int i = 0; i + 2 <= h.length(); i += 2) {
			try {
				set.add(Integer.parseInt(h.substring(i, i + 2), 16));
			}
			catch (Exception e) {
				// skip malformed pair
			}
		}
		return set;
	}

	/** True if any byte of the address (over the pointer width) is a bad byte. */
	private boolean addressHasBadByte(ghidra.program.model.address.Address a, Set<Integer> bad) {
		long off = a.getOffset();
		int pb = ptrBytes();
		for (int i = 0; i < pb; i++) {
			int b = (int) ((off >>> (8 * i)) & 0xFF);
			if (bad.contains(b)) {
				return true;
			}
		}
		return false;
	}

	private void updateStatus() {
		if (statusLabel == null) {
			return;
		}
		if (currentProgram == null) {
			statusLabel.setText("No program open.");
			return;
		}
		int shown = gadgetModel == null ? 0 : gadgetModel.getRowCount();
		String arch = currentProgram.getDefaultPointerSize() == 8 ? "x86-64" : "x86";
		statusLabel.setText(arch + " | " + shown + " shown / " + allGadgets.size() + " found");
	}

	private void navigateToSelectedGadget() {
		int row = gadgetTable.getSelectedRow();
		if (row < 0) {
			return;
		}
		Gadget g = gadgetModel.get(row);
		GoToService gs = tool.getService(GoToService.class);
		if (gs != null) {
			gs.goTo(g.getAddress());
		}
	}

	private void addSelectedToChain() {
		int[] rows = gadgetTable.getSelectedRows();
		if (rows.length == 0) {
			return;
		}
		for (int r : rows) {
			chainModel.add(ChainEntry.gadget(gadgetModel.get(r)));
		}
		refreshExport();
	}

	private void insertTemplate() {
		if (currentProgram == null) {
			Msg.showInfo(this, mainPanel, "ROP Chain Builder", "Open a program first.");
			return;
		}
		RopTemplates.TemplateInfo ti = (RopTemplates.TemplateInfo) templateBox.getSelectedItem();
		if (ti == null) {
			return;
		}
		RopTemplates templates = new RopTemplates(currentProgram, allGadgets);
		RopTemplates.Result res = templates.build(ti.id);
		for (ChainEntry e : res.entries) {
			chainModel.add(e);
		}
		refreshExport();
		if (!res.warnings.isEmpty()) {
			StringBuilder sb = new StringBuilder("Template inserted with notes:\n\n");
			for (String w : res.warnings) {
				sb.append("  - ").append(w).append("\n");
			}
			Msg.showInfo(this, mainPanel, "Template: " + ti.label, sb.toString());
		}
	}

	private void moveChain(int delta) {
		int row = chainTable.getSelectedRow();
		int target = row + delta;
		if (row < 0 || target < 0 || target >= chainModel.getRowCount()) {
			return;
		}
		chainModel.swap(row, target);
		chainTable.getSelectionModel().setSelectionInterval(target, target);
		refreshExport();
	}

	private void removeChainSelected() {
		int row = chainTable.getSelectedRow();
		if (row < 0) {
			return;
		}
		chainModel.remove(row);
		refreshExport();
	}

	private void editChainValue() {
		int row = chainTable.getSelectedRow();
		if (row < 0) {
			return;
		}
		ChainEntry e = chainModel.get(row);
		String cur = e.getValue() == null ? "0x0" : "0x" + Long.toHexString(e.getValue());
		String in = JOptionPane.showInputDialog(mainPanel,
			"Value for slot " + row + " (" + e.getDescription() + ")\nHex (0x...) or decimal:", cur);
		if (in == null) {
			return;
		}
		Long v = parseNumber(in.trim());
		if (v == null) {
			Msg.showInfo(this, mainPanel, "ROP Chain Builder", "Could not parse: " + in);
			return;
		}
		e.setConstant(v);
		chainModel.fireTableRowsUpdated(row, row);
		refreshExport();
	}

	private void addRawValue() {
		String in = JOptionPane.showInputDialog(mainPanel,
			"Raw stack value (hex 0x... or decimal):", "0x0");
		if (in == null) {
			return;
		}
		Long v = parseNumber(in.trim());
		if (v == null) {
			Msg.showInfo(this, mainPanel, "ROP Chain Builder", "Could not parse: " + in);
			return;
		}
		chainModel.add(ChainEntry.value(v, "raw value"));
		refreshExport();
	}

	private Long parseNumber(String s) {
		try {
			s = s.trim();
			if (s.startsWith("0x") || s.startsWith("0X")) {
				return Long.parseUnsignedLong(s.substring(2), 16);
			}
			if (s.startsWith("-")) {
				return Long.parseLong(s);
			}
			return Long.parseUnsignedLong(s, 10);
		}
		catch (Exception e) {
			return null;
		}
	}

	private int ptrBytes() {
		return currentProgram == null ? 8 : currentProgram.getDefaultPointerSize();
	}

	private void refreshExport() {
		ChainExporter.Format fmt = (ChainExporter.Format) exportBox.getSelectedItem();
		if (fmt == null) {
			fmt = ChainExporter.Format.LISTING;
		}
		ChainExporter exp = new ChainExporter(ptrBytes());
		exportArea.setText(exp.export(fmt, chainModel.rows()));
		exportArea.setCaretPosition(0);
	}

	private void copyExport() {
		StringSelection sel = new StringSelection(exportArea.getText());
		Toolkit.getDefaultToolkit().getSystemClipboard().setContents(sel, null);
	}

	private void saveExport() {
		if (exportArea.getText().isEmpty()) {
			refreshExport();
		}
		JFileChooser fc = new JFileChooser();
		fc.setSelectedFile(new File("rop_chain.txt"));
		if (fc.showSaveDialog(mainPanel) != JFileChooser.APPROVE_OPTION) {
			return;
		}
		File f = fc.getSelectedFile();
		try (FileWriter w = new FileWriter(f)) {
			w.write(exportArea.getText());
			Msg.showInfo(this, mainPanel, "ROP Chain Builder", "Saved: " + f.getAbsolutePath());
		}
		catch (Exception e) {
			Msg.showError(this, mainPanel, "ROP Chain Builder", "Save failed: " + e.getMessage(), e);
		}
	}

	// ------------------------------------------------------------ table models

	private class GadgetTableModel extends AbstractTableModel {
		private final String[] cols = { "Address", "Instructions", "#", "Bytes", "Tags" };
		private List<Gadget> data = new ArrayList<>();

		void setData(List<Gadget> d) {
			this.data = d;
			fireTableDataChanged();
		}

		Gadget get(int row) {
			return data.get(row);
		}

		@Override
		public int getRowCount() {
			return data.size();
		}

		@Override
		public int getColumnCount() {
			return cols.length;
		}

		@Override
		public String getColumnName(int c) {
			return cols[c];
		}

		@Override
		public Object getValueAt(int r, int c) {
			Gadget g = data.get(r);
			switch (c) {
				case 0:
					return g.getAddress().toString();
				case 1:
					return g.getText();
				case 2:
					return g.getInstructionCount();
				case 3:
					return g.getByteLength();
				case 4:
					return g.getTagString();
				default:
					return "";
			}
		}
	}

	private class ChainTableModel extends AbstractTableModel {
		private final String[] cols = { "#", "Value", "Type", "Description" };
		private final List<ChainEntry> rows = new ArrayList<>();

		List<ChainEntry> rows() {
			return rows;
		}

		ChainEntry get(int r) {
			return rows.get(r);
		}

		void add(ChainEntry e) {
			rows.add(e);
			fireTableDataChanged();
		}

		void remove(int r) {
			rows.remove(r);
			fireTableDataChanged();
		}

		void clear() {
			rows.clear();
			fireTableDataChanged();
		}

		void swap(int a, int b) {
			ChainEntry t = rows.get(a);
			rows.set(a, rows.get(b));
			rows.set(b, t);
			fireTableDataChanged();
		}

		@Override
		public int getRowCount() {
			return rows.size();
		}

		@Override
		public int getColumnCount() {
			return cols.length;
		}

		@Override
		public String getColumnName(int c) {
			return cols[c];
		}

		@Override
		public Object getValueAt(int r, int c) {
			ChainEntry e = rows.get(r);
			switch (c) {
				case 0:
					return r;
				case 1:
					return e.displayWord(ptrBytes(), 0xdeadbeefdeadbeefL);
				case 2:
					return e.getKind().toString();
				case 3:
					return e.getDescription();
				default:
					return "";
			}
		}
	}
}
