/**
 * Provides text presentation, tooltip content, and document bindings for Swing views.
 *
 * <ul>
 *   <li>{@link Tooltips} supplies HTML formatting and popup placement. {@link ExporterTooltips}
 *       owns help within one exporter tree, including {@link ExporterChartPanel} entity tips.</li>
 *   <li>{@link ExportFieldTooltips} and {@link ExportFieldSectionTooltips} describe export fields
 *       and groups without changing their schema paths.</li>
 *   <li>{@link ValidationIndicator} and {@link RegexIndicatorBinder} present inline validity.</li>
 *   <li>{@link HighlighterManager}, {@link Doc}, and the wrapping editor/view helpers manage
 *       text-component presentation and document notifications.</li>
 * </ul>
 *
 * <p>Caller must access Swing components and documents on the EDT. Pure label and HTML-formatting
 * methods can be used without a component. Tooltip ownership leaves the host's shared timing and
 * popup factory unchanged; close the owner when unloading its UI.</p>
 */
package ai.anomalousvectors.tools.burp.ui.text;
