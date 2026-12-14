/**
 * Composes the extension's Config, Log, Stats, and About views.
 *
 * <p>The {@link ai.anomalousvectors.tools.burp.ui.BurpExporterPanel} is the top-level tab
 * added to Burp. It embeds dedicated subpanels for configuration
 * ({@link ai.anomalousvectors.tools.burp.ui.ConfigPanel}), logging
 * ({@link ai.anomalousvectors.tools.burp.ui.LogPanel}), statistics, and the about box.</p>
 *
 * <p>{@link ai.anomalousvectors.tools.burp.ui.ConfigPanel} composes the configuration subpanels
 * and binds their controls to typed runtime state. It delegates connection tests and
 * configuration import/export to
 * {@link ai.anomalousvectors.tools.burp.ui.controller.ConfigController}, which coordinates
 * background tasks and reports results through the
 * {@link ai.anomalousvectors.tools.burp.ui.controller.ConfigController.Ui} callback surface.
 * The controller never touches Swing components directly; it communicates via status strings
 * and typed state objects.</p>
 *
 * <p>{@link ai.anomalousvectors.tools.burp.ui.ExportShutdownCoordinator} shares the Config Stop
 * workflow with extension unload. It retires producers and settles accepted writes before final
 * statistics, retaining run context until bounded shutdown completes.</p>
 *
 * <p>Caller must construct and mutate Swing views on the EDT. Background owners perform
 * destination, filesystem and native clipboard work; immutable display snapshots and status callbacks carry
 * results back to the views. Log and Stats share one bounded clipboard lane, with view-generation
 * fencing on detach and owner retirement on unload. Stats process sampling has its own coalesced
 * worker, independent of clipboard delivery; completed readings return to the EDT with their age.
 * Pure formatting helpers do not require Swing access.</p>
 */
package ai.anomalousvectors.tools.burp.ui;
