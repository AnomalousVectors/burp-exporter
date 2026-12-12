package ai.anomalousvectors.tools.burp.ui.text;

import static org.assertj.core.api.Assertions.assertThat;

import java.awt.Color;
import java.awt.Font;
import java.awt.Insets;
import java.awt.Rectangle;
import java.awt.geom.Point2D;
import java.awt.geom.Rectangle2D;
import java.awt.image.BufferedImage;

import javax.swing.JTextArea;
import javax.swing.SwingUtilities;
import javax.swing.text.BadLocationException;
import javax.swing.text.DefaultHighlighter;
import javax.swing.text.PlainDocument;
import javax.swing.text.Position;
import javax.swing.text.Utilities;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

/** Verifies plain-text wrapping, indentation and interaction against actual painted output. */
class IndentedWrappedPlainViewTest {
    private static final String TABBED = "A".repeat(100) + "\nsecond\tline " + "word ".repeat(50) + "\n\nlast";

    @ParameterizedTest
    @CsvSource({"120,12", "200,12", "420,12", "120,17", "200,17", "420,17"})
    void caretHitTestingAndPaintShareContinuationIndent(int width, int fontSize) throws Exception {
        SwingUtilities.invokeAndWait(() -> {
            try {
                JTextArea area = area("A".repeat(160), width, fontSize);
                BufferedImage image = paint(area);
                int offset = firstContinuation(area);
                Rectangle2D bounds = area.modelToView2D(offset);
                assertThat(bounds.getX()).isEqualTo(16);
                assertThat(firstInkX(image, bounds) - firstInkX(image, area.modelToView2D(0))).isEqualTo(16);
                assertGeometry(area);
                assertThat(area.getDocument()).isInstanceOf(PlainDocument.class);
            } catch (BadLocationException failure) {
                throw new AssertionError(failure);
            }
        });
    }

    @ParameterizedTest
    @ValueSource(ints = {120, 200, 420})
    void tabsBlankLinesAndFinalCaretRoundTrip(int width) throws Exception {
        SwingUtilities.invokeAndWait(() -> {
            try {
                JTextArea area = area(TABBED, width, 12);
                for (int tabs : new int[] {0, 4, 8}) {
                    area.setTabSize(tabs);
                    paint(area);
                    assertGeometry(area);
                }
                assertThat(area.getText()).isEqualTo(TABBED);
            } catch (BadLocationException failure) {
                throw new AssertionError(failure);
            }
        });
    }

    @Test
    void searchHighlightAndSelectionStartAtPaintedContinuation() throws Exception {
        SwingUtilities.invokeAndWait(() -> {
            try {
                JTextArea area = area("A".repeat(100), 200, 12);
                BufferedImage ordinary = paint(area);
                int firstRowInkX = firstInkX(ordinary, area.modelToView2D(0));
                int offset = firstContinuation(area);
                area.getHighlighter().addHighlight(offset, offset + 3, new DefaultHighlighter.DefaultHighlightPainter(Color.YELLOW));
                Rectangle2D bounds = area.modelToView2D(offset);
                BufferedImage highlighted = paint(area);
                assertThat(new Color(highlighted.getRGB(15, (int) bounds.getY()))).isEqualTo(Color.WHITE);
                assertThat(new Color(highlighted.getRGB(16, (int) bounds.getY()))).isEqualTo(Color.YELLOW);
                area.getHighlighter().removeAllHighlights();
                area.setSelectionColor(Color.CYAN);
                area.setSelectedTextColor(Color.MAGENTA);
                area.select(offset, offset + 3);
                area.getCaret().setSelectionVisible(true);
                BufferedImage selected = paint(area);
                assertThat(new Color(selected.getRGB(15, (int) bounds.getY()))).isEqualTo(Color.WHITE);
                assertThat(new Color(selected.getRGB(16, (int) bounds.getY()))).isEqualTo(Color.CYAN);
                assertThat(area.getSelectedText()).isEqualTo("AAA");
                assertThat(firstColorX(selected, bounds, Color.MAGENTA) - firstRowInkX).isEqualTo(16);
                var ui = area.getUI();
                assertThat(ui.modelToView2D(area, offset, Position.Bias.Backward).getY()).isLessThan(bounds.getY());
            } catch (BadLocationException failure) {
                throw new AssertionError(failure);
            }
        });
    }

    @Test
    void resizeFontEditsAndRefreshRebuildGeometryWithoutChangingContent() throws Exception {
        SwingUtilities.invokeAndWait(() -> {
            try {
                JTextArea area = area(TABBED, 200, 12);
                var document = area.getDocument();
                for (int width : new int[] {80, 420, 200}) {
                    area.setSize(width, 3000);
                    paint(area);
                    assertGeometry(area);
                }
                area.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 17));
                document.insertString(4, "\ninserted\ttab\n", null);
                document.remove(0, 2);
                area.append("\n" + "long-token-".repeat(80));
                paint(area);
                assertGeometry(area);
                String content = area.getText();
                for (boolean wordWrap : new boolean[] {false, true}) {
                    area.setWrapStyleWord(wordWrap);
                    paint(area);
                    assertGeometry(area);
                }
                area.setUI(new IndentedWrappedTextAreaUI());
                paint(area);
                assertGeometry(area);
                assertThat(area.getDocument()).isSameAs(document);
                assertThat(area.getText()).isEqualTo(content);
            } catch (BadLocationException failure) {
                throw new AssertionError(failure);
            }
        });
    }

    @ParameterizedTest
    @ValueSource(ints = {1, 8, 16, 80, 200})
    void unicodeAndVeryNarrowWidthsDoNotSplitSurrogateRows(int width) throws Exception {
        SwingUtilities.invokeAndWait(() -> {
            try {
                String text = "😀😀😀 " + "naïve 中文 résumé ".repeat(12) + "\n";
                JTextArea area = area(text, width, 12);
                paint(area);
                double previousY = -1;
                for (int offset = 0; offset < text.length(); offset++) {
                    Rectangle2D bounds = area.modelToView2D(offset);
                    if (bounds.getY() != previousY) assertThat(Character.isLowSurrogate(text.charAt(offset))).isFalse();
                    assertThat(bounds.getY()).isGreaterThanOrEqualTo(previousY);
                    previousY = bounds.getY();
                }
                assertThat(area.getText()).isEqualTo(text);
                assertThat(area.getPreferredSize().height).isPositive();
            } catch (BadLocationException failure) {
                throw new AssertionError(failure);
            }
        });
    }

    @Test
    void insetsClippedRepaintAndRowNavigationUseTheSameLayout() throws Exception {
        SwingUtilities.invokeAndWait(() -> {
            try {
                JTextArea area = area(TABBED, 200, 12);
                area.setMargin(new Insets(5, 9, 7, 11));
                BufferedImage full = paint(area);
                int offset = firstContinuation(area);
                Rectangle2D bounds = area.modelToView2D(offset);
                assertThat(bounds.getX()).isEqualTo(25);
                assertThat(area.modelToView2D(0).getX()).isEqualTo(9);
                assertGeometry(area);
                assertThat(Utilities.getRowStart(area, offset + 2)).isEqualTo(offset);
                assertThat(Utilities.getRowEnd(area, offset + 2)).isGreaterThanOrEqualTo(offset + 2);
                BufferedImage clipped = new BufferedImage(area.getWidth(), area.getHeight(), BufferedImage.TYPE_INT_RGB);
                Rectangle clip = new Rectangle(0, (int) bounds.getY(), area.getWidth(), (int) bounds.getHeight());
                var graphics = clipped.createGraphics();
                try {
                    graphics.setClip(clip);
                    area.paint(graphics);
                } finally {
                    graphics.dispose();
                }
                for (int y = clip.y; y < clip.y + clip.height; y++) {
                    for (int x = 0; x < clip.width; x++) assertThat(clipped.getRGB(x, y)).isEqualTo(full.getRGB(x, y));
                }
            } catch (BadLocationException failure) {
                throw new AssertionError(failure);
            }
        });
    }

    @Test
    void emptyAndReplacedDocumentsKeepAValidFinalCaret() throws Exception {
        SwingUtilities.invokeAndWait(() -> {
            try {
                JTextArea area = area("", 200, 12);
                for (String text : new String[] {"", "\n", "\n\n", TABBED, "short", ""}) {
                    area.setText(text);
                    paint(area);
                    assertGeometry(area);
                    assertThat(area.getText()).isEqualTo(text);
                }
            } catch (BadLocationException failure) {
                throw new AssertionError(failure);
            }
        });
    }

    private static JTextArea area(String text, int width, int fontSize) {
        JTextArea area = new JTextArea(text);
        area.setFont(new Font(Font.MONOSPACED, Font.PLAIN, fontSize));
        area.setMargin(new Insets(0, 0, 0, 0));
        area.setBorder(null);
        area.setForeground(Color.BLACK);
        area.setBackground(Color.WHITE);
        area.setLineWrap(true);
        area.setWrapStyleWord(true);
        area.setUI(new IndentedWrappedTextAreaUI());
        area.setSize(width, 3000);
        return area;
    }

    private static BufferedImage paint(JTextArea area) {
        BufferedImage image = new BufferedImage(area.getWidth(), area.getHeight(), BufferedImage.TYPE_INT_RGB);
        var graphics = image.createGraphics();
        try {
            area.paint(graphics);
        } finally {
            graphics.dispose();
        }
        return image;
    }

    private static int firstContinuation(JTextArea area) throws BadLocationException {
        double firstY = area.modelToView2D(0).getY();
        int offset = 1;
        while (area.modelToView2D(offset).getY() == firstY) offset++;
        return offset;
    }

    private static void assertGeometry(JTextArea area) throws BadLocationException {
        String text = area.getText();
        for (int offset = 0; offset <= area.getDocument().getLength(); offset++) {
            Rectangle2D bounds = area.modelToView2D(offset);
            int hit = area.viewToModel2D(new Point2D.Double(bounds.getX(), bounds.getCenterY()));
            // Zero-width tabs share a boundary with the following character.
            if (offset < text.length() && text.charAt(offset) == '\t' && area.getTabSize() == 0) continue;
            assertThat(hit).as("hit at offset %s (%s)", offset, bounds).isEqualTo(offset);
            assertThat(bounds.getX()).isBetween(0.0, (double) area.getWidth());
        }
    }

    private static int firstInkX(BufferedImage image, Rectangle2D row) {
        return firstColorX(image, row, Color.BLACK);
    }

    private static int firstColorX(BufferedImage image, Rectangle2D row, Color color) {
        int first = image.getWidth();
        for (int y = (int) row.getY(); y < row.getY() + row.getHeight(); y++) {
            for (int x = 0; x < image.getWidth(); x++) {
                if (image.getRGB(x, y) == color.getRGB()) first = Math.min(first, x);
            }
        }
        return first;
    }
}
