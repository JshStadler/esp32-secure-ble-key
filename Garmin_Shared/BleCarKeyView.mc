using Toybox.WatchUi;
using Toybox.Graphics;
using Toybox.Application;

class BleCarKeyView extends WatchUi.View {
    var _bleHandler;
    function initialize(bleHandler) {
        View.initialize();
        _bleHandler = bleHandler;
    }

    function onUpdate(dc) {
        var h = dc.getHeight();
        var x = dc.getWidth() / 2;
        var center = Graphics.TEXT_JUSTIFY_CENTER | Graphics.TEXT_JUSTIFY_VCENTER;
        var queued = _bleHandler.hasPendingPress();
        var checking = _bleHandler.isChecking();
        var busy = checking || _bleHandler.isSending();
        var ready = _bleHandler.isConnected();
        var status = _bleHandler.getStatusText();
        if (checking) { status = "Checking result"; }
        else if (_bleHandler.uncertain()) { status = "Unable to confirm"; }
        else if (queued) { status = "Queued for " + _bleHandler.secondsLeft().toString() + "s"; }
        else if (status.find("Connection slow") != null) { status = "Connecting"; }
        else if (status.find("Retrying") != null) { status = "Retrying"; }

        var accent = (queued || busy) ? 0xffc34b :
            (_bleHandler.uncertain() ? 0xff857a : (ready ? 0x56e3b0 : 0x91c7ff));
        dc.setColor(Graphics.COLOR_BLACK, Graphics.COLOR_BLACK);
        dc.clear();
        dc.setColor(Graphics.COLOR_LT_GRAY, Graphics.COLOR_TRANSPARENT);
        dc.drawText(x, h * 0.14, Graphics.FONT_TINY, Application.loadResource(Rez.Strings.AppName), center);
        var issue = _bleHandler.getKeyIssue();
        if (issue != null) {
            // Keep setup text near the wide part of the round display.
            dc.setColor(0xffc34b, Graphics.COLOR_TRANSPARENT);
            dc.drawText(x, h * 0.30, Graphics.FONT_SMALL, issue, center);
            dc.setColor(Graphics.COLOR_WHITE, Graphics.COLOR_TRANSPARENT);
            dc.drawText(x, h * 0.46, Graphics.FONT_TINY, Application.loadResource(Rez.Strings.KeySource), center);
            dc.drawText(x, h * 0.58, Graphics.FONT_TINY, "37 chars, starts RK", center);
            dc.setColor(0x91c7ff, Graphics.COLOR_TRANSPARENT);
            dc.drawText(x, h * 0.74, Graphics.FONT_TINY, "Sync Connect IQ", center);
            return;
        }
        dc.setColor(accent, Graphics.COLOR_TRANSPARENT);
        var font = Graphics.FONT_SMALL;
        if (dc.getTextWidthInPixels(status, font) > x * 1.65) { font = Graphics.FONT_TINY; }
        dc.drawText(x, h * 0.27, font, status, center);

        var y = h * 0.565;
        var radius = h * 0.19;
        dc.setPenWidth(3);
        dc.drawCircle(x, y, radius + 5);
        dc.fillCircle(x, y, radius - 2);
        dc.setColor(Graphics.COLOR_BLACK, Graphics.COLOR_TRANSPARENT);
        dc.drawText(x, y, Graphics.FONT_SMALL, queued ? "Cancel" : (busy ? "Wait" : "Press"), center);
        dc.setColor(Graphics.COLOR_WHITE, Graphics.COLOR_TRANSPARENT);
        var gate = _bleHandler.gateLabel();
        dc.drawText(x, h * 0.86, Graphics.FONT_TINY,
            queued ? "SELECT cancels" : (busy ? "Please wait" : (gate == null ? "Use SELECT" : gate)), center);
    }
}
