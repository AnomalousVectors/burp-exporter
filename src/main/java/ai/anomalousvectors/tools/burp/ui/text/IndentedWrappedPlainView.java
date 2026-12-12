package ai.anomalousvectors.tools.burp.ui.text;

import java.awt.Color;
import java.awt.Font;
import java.awt.FontMetrics;
import java.awt.Graphics;
import java.awt.Graphics2D;
import java.awt.Rectangle;
import java.awt.Shape;
import java.awt.geom.Rectangle2D;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import javax.swing.JTextArea;
import javax.swing.event.DocumentEvent;
import javax.swing.text.BadLocationException;
import javax.swing.text.BoxView;
import javax.swing.text.Element;
import javax.swing.text.Highlighter;
import javax.swing.text.LayeredHighlighter;
import javax.swing.text.Position;
import javax.swing.text.Segment;
import javax.swing.text.TabExpander;
import javax.swing.text.Utilities;
import javax.swing.text.View;
import javax.swing.text.ViewFactory;

/**
 * Lays out plain-text log lines with a shared continuation indent for drawing and hit-testing.
 *
 * <p>Caller must invoke on the EDT. The document remains plain text; cached row boundaries belong
 * only to their logical line and are rebuilt after text, width, font or tab-size changes.</p>
 */
public final class IndentedWrappedPlainView extends BoxView {
    private static final int CONTINUATION_INDENT = 16;

    /**
     * Creates the vertical view for the document's logical lines.
     *
     * @param elem plain document root represented by this view
     */
    public IndentedWrappedPlainView(Element elem) {
        super(elem, View.Y_AXIS);
    }

    static View create(Element elem) {
        return elem.isLeaf() ? new LineView(elem) : new IndentedWrappedPlainView(elem);
    }

    /**
     * Allows a wrapped log to fit its viewport without a horizontal minimum width.
     *
     * @param axis view axis
     * @return zero for horizontal layout, otherwise the logical lines' minimum span
     */
    @Override
    public float getMinimumSpan(int axis) {
        return axis == View.X_AXIS ? 0 : super.getMinimumSpan(axis);
    }

    /**
     * Invalidates height requirements when a width change can reflow logical lines.
     *
     * @param width allocated width in pixels
     * @param height allocated height in pixels
     */
    @Override
    public void setSize(float width, float height) {
        if ((int) width != getWidth()) preferenceChanged(null, true, true);
        super.setSize(width, height);
    }

    /** One plain logical line; all consumers share its relative soft-wrap boundaries. */
    private static final class LineView extends View implements TabExpander {
        private int[] rowEnds;
        private int layoutWidth;
        private Font layoutFont;
        private int layoutTabSize;
        private boolean layoutWordWrap;
        private FontMetrics metrics;
        private float tabBase;

        private LineView(Element elem) {
            super(elem);
        }

        private JTextArea area() {
            return (JTextArea) getContainer();
        }

        private int width() {
            int width = ((BoxView) getParent()).getWidth();
            return width == Integer.MAX_VALUE ? 100 : Math.max(1, width);
        }

        private int indent(int row) {
            return row == 0 ? 0 : Math.min(CONTINUATION_INDENT, Math.max(0, layoutWidth - 1));
        }

        private void layoutRows() {
            JTextArea area = area();
            int width = width();
            Font font = area.getFont();
            int tabSize = area.getTabSize();
            boolean wordWrap = area.getWrapStyleWord();
            if (rowEnds != null && width == layoutWidth && font.equals(layoutFont)
                    && tabSize == layoutTabSize && wordWrap == layoutWordWrap) return;
            layoutWidth = width;
            layoutFont = font;
            layoutTabSize = tabSize;
            layoutWordWrap = wordWrap;
            metrics = area.getFontMetrics(font);
            tabBase = 0;
            List<Integer> ends = new ArrayList<>();
            int start = getStartOffset();
            int end = Math.min(getEndOffset(), getDocument().getLength());
            Segment text = new Segment();
            int position = start;
            do {
                int next = end;
                try {
                    getDocument().getText(position, end - position, text);
                    float x = ends.isEmpty() ? 0 : Math.min(CONTINUATION_INDENT, width - 1);
                    if (area.getLineWrap()) {
                        int count = wordWrap
                                ? Utilities.getBreakLocation(text, metrics, x, (float) width, this, position)
                                : Utilities.getTabbedTextOffset(text, metrics, x, (float) width, this, position, false);
                        next = Math.min(end, position + Math.max(1, count));
                        // A narrow viewport must not split a surrogate pair or stall the layout.
                        if (next < end && Character.isLowSurrogate(text.array[text.offset + next - position])
                                && Character.isHighSurrogate(text.array[text.offset + next - position - 1])) {
                            next = next - 1 > position ? next - 1 : next + 1;
                        }
                    }
                } catch (BadLocationException failure) {
                    throw new IllegalStateException("Log line no longer matches its document", failure);
                }
                ends.add(next - start);
                position = next;
            } while (position < end);
            rowEnds = new int[ends.size()];
            for (int row = 0; row < rowEnds.length; row++) {
                rowEnds[row] = ends.get(row);
            }
        }

        /** {@inheritDoc} */
        @Override
        public float getPreferredSpan(int axis) {
            layoutRows();
            return switch (axis) {
                case View.X_AXIS -> layoutWidth;
                case View.Y_AXIS -> (float) rowEnds.length * metrics.getHeight();
                default -> throw new IllegalArgumentException("Invalid view axis: " + axis);
            };
        }

        /** {@inheritDoc} */
        @Override
        public float getMinimumSpan(int axis) {
            return axis == View.X_AXIS ? 0 : getPreferredSpan(axis);
        }

        /** {@inheritDoc} */
        @Override
        public float getMaximumSpan(int axis) {
            return axis == View.X_AXIS ? Integer.MAX_VALUE : getPreferredSpan(axis);
        }

        /** Expands tabs on the logical line's shared grid, including continuation rows. */
        @Override
        public float nextTabStop(float x, int tabOffset) {
            float tabWidth = layoutTabSize * (float) layoutFont.getStringBounds("m", metrics.getFontRenderContext()).getWidth();
            return tabWidth <= 0 ? x : tabBase + ((int) ((x - tabBase) / tabWidth) + 1) * tabWidth;
        }

        /** Paints text and layered highlights using the caret's row geometry. */
        @Override
        public void paint(Graphics graphics, Shape allocation) {
            layoutRows();
            Rectangle bounds = allocation.getBounds();
            Graphics2D g = (Graphics2D) graphics.create();
            try {
                g.setFont(layoutFont);
                tabBase = bounds.x;
                JTextArea area = area();
                Highlighter highlighter = area.getHighlighter();
                Color ordinary = area.isEnabled() ? area.getForeground() : area.getDisabledTextColor();
                boolean selected = area.getCaret().isSelectionVisible() && highlighter != null;
                Rectangle clip = g.getClipBounds();
                int firstRow = clip == null ? 0 : Math.max(0, (clip.y - bounds.y) / metrics.getHeight());
                int lastRow = clip == null ? rowEnds.length - 1
                        : Math.min(rowEnds.length - 1, (clip.y + clip.height - bounds.y) / metrics.getHeight());
                int start = getStartOffset() + (firstRow == 0 ? 0 : rowEnds[Math.min(firstRow, rowEnds.length) - 1]);
                for (int row = firstRow; row <= lastRow; row++) {
                    int end = getStartOffset() + rowEnds[row];
                    float y = bounds.y + (float) row * metrics.getHeight() + metrics.getAscent();
                    if (highlighter instanceof LayeredHighlighter layered) {
                        layered.paintLayeredHighlights(g, start, end, allocation, area, this);
                    }
                    int selectionStart = selected ? Math.max(start, Math.min(end, area.getSelectionStart())) : end;
                    int selectionEnd = selected ? Math.max(selectionStart, Math.min(end, area.getSelectionEnd())) : end;
                    float x = bounds.x + indent(row);
                    x = draw(g, start, selectionStart, x, y, ordinary);
                    x = draw(g, selectionStart, selectionEnd, x, y, area.getSelectedTextColor());
                    draw(g, selectionEnd, end, x, y, ordinary);
                    start = end;
                }
            } finally {
                g.dispose();
            }
        }

        private float draw(Graphics2D graphics, int start, int end, float x, float y, Color color) {
            if (start == end) return x;
            graphics.setColor(color);
            return Utilities.drawTabbedText(text(start, end), x, y, graphics, this, start);
        }

        private Segment text(int start, int end) {
            Segment text = new Segment();
            try {
                getDocument().getText(start, end - start, text);
                return text;
            } catch (BadLocationException failure) {
                throw new IllegalStateException("Log line no longer matches its document", failure);
            }
        }

        /** Maps a document position to its indented row, honoring soft-wrap bias. */
        @Override
        public Shape modelToView(int position, Shape allocation, Position.Bias bias) throws BadLocationException {
            layoutRows();
            int end = Math.min(getEndOffset(), getDocument().getLength());
            if (position < getStartOffset() || position > end) throw new BadLocationException("Invalid log position", position);
            int relative = position - getStartOffset();
            int row = Arrays.binarySearch(rowEnds, relative);
            row = row < 0 ? Math.min(rowEnds.length - 1, -row - 1)
                    : Math.min(rowEnds.length - 1, row + (bias == Position.Bias.Forward ? 1 : 0));
            int start = getStartOffset() + (row == 0 ? 0 : rowEnds[row - 1]);
            Rectangle bounds = allocation.getBounds();
            tabBase = bounds.x;
            float x = bounds.x + indent(row);
            x += Utilities.getTabbedTextWidth(text(start, position), metrics, x, this, start);
            return new Rectangle2D.Float(x, bounds.y + (float) row * metrics.getHeight(), 1, metrics.getHeight());
        }

        /** Maps a point using the same text measurement and tab grid used when painting. */
        @Override
        public int viewToModel(float x, float y, Shape allocation, Position.Bias[] bias) {
            layoutRows();
            Rectangle bounds = allocation.getBounds();
            bias[0] = Position.Bias.Forward;
            if (y < bounds.y) return getStartOffset();
            int row = Math.min(rowEnds.length - 1, Math.max(0, (int) ((y - bounds.y) / metrics.getHeight())));
            int start = getStartOffset() + (row == 0 ? 0 : rowEnds[row - 1]);
            int end = getStartOffset() + rowEnds[row];
            tabBase = bounds.x;
            float left = bounds.x + indent(row);
            int count = Utilities.getTabbedTextOffset(text(start, end), metrics, left, Math.max(left, x), this, start, false);
            int limit = row < rowEnds.length - 1 || end == getEndOffset() ? end - 1 : end;
            return Math.max(start, Math.min(start + count, limit));
        }

        private void invalidate(Shape allocation) {
            rowEnds = null;
            preferenceChanged(null, true, true);
            if (allocation != null) getContainer().repaint();
        }

        /** Invalidates only this logical line after insertion. */
        @Override
        public void insertUpdate(DocumentEvent event, Shape allocation, ViewFactory factory) {
            invalidate(allocation);
        }

        /** Invalidates only this logical line after removal. */
        @Override
        public void removeUpdate(DocumentEvent event, Shape allocation, ViewFactory factory) {
            invalidate(allocation);
        }
    }
}
