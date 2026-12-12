package ai.anomalousvectors.tools.burp.ui.text;

import javax.swing.plaf.basic.BasicTextAreaUI;
import javax.swing.text.Element;
import javax.swing.text.View;

/**
 * Text area UI that uses {@link IndentedWrappedPlainView} so wrapped lines
 * get a continuation indent in the log panel.
 */
public final class IndentedWrappedTextAreaUI extends BasicTextAreaUI {

    /**
     * Creates a root or logical-line view with consistent continuation geometry.
     *
     * <p>Caller must invoke on the EDT.</p>
     *
     * @param elem plain document element represented by the view
     * @return a wrapping root or its plain-text logical line
     */
    @Override
    public View create(Element elem) {
        return IndentedWrappedPlainView.create(elem);
    }
}
