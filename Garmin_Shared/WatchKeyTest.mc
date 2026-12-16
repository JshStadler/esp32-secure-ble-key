using Toybox.Test;
using Toybox.Graphics;
using Toybox.System;
using Toybox.Application;

(:test)
function watchKeyValidation(logger) {
    var secret = "0123456789abcdef0123456789abcdef";
    Test.assertEqual("No watch key", watchKeyIssue(null));
    Test.assertEqual("No watch key", watchKeyIssue(""));
    Test.assertEqual("No watch key", watchKeyIssue("SET_IN_CONNECT_IQ"));
    Test.assertEqual("Wrong key type", watchKeyIssue(secret));
    Test.assertEqual("Wrong length", watchKeyIssue("RK01-" + secret.substring(1,32)));
    Test.assertEqual("Invalid slot", watchKeyIssue("RK00-" + secret));
    Test.assertEqual("Invalid slot", watchKeyIssue("RK17-" + secret));
    Test.assertEqual("Invalid key", watchKeyIssue("RK0a-" + secret));
    Test.assertEqual("Invalid key", watchKeyIssue("RK01_" + secret));
    Test.assertEqual("Invalid key", watchKeyIssue("RK01-" + secret.toUpper()));
    for (var slot = 1; slot <= 16; slot++) {
        Test.assert(watchKeyIssue("RK" + slot.format("%02d") + "-" + secret) == null);
    }
    return true;
}

(:test)
function watchSetupFits(logger) {
    var buffer = Graphics.createBufferedBitmap({:width=>8, :height=>8}).get();
    var dc = buffer.getDc();
    var width = System.getDeviceSettings().screenWidth;
    var tiny = Graphics.FONT_TINY;
    Test.assert(dc.getTextWidthInPixels("Wrong key type", Graphics.FONT_SMALL) < width * 0.82);
    Test.assert(dc.getTextWidthInPixels(Application.loadResource(Rez.Strings.KeySource), tiny) < width * 0.92);
    Test.assert(dc.getTextWidthInPixels("37 chars, starts RK", tiny) < width * 0.92);
    Test.assert(dc.getTextWidthInPixels("Sync Connect IQ", tiny) < width * 0.78);
    return true;
}

(:test)
function adaptiveRetryTest(logger) {
    var handler = new BleHandler();
    var expected = [1500, 1500, 3000, 6000, 12000, 20000, 20000];
    for (var i = 0; i < expected.size(); i++) {
        handler._retries = i+1;
        Toybox.Test.assert(handler.retryDelay() == expected[i]);
    }
    handler._hasPendingPress = true;
    Toybox.Test.assert(handler.retryDelay() == 1500);
    handler._hasPendingPress = false;
    handler._checking = true;
    Toybox.Test.assert(handler.retryDelay() == 3000);
    handler._retries = 1;
    Toybox.Test.assert(handler.retryDelay() == 400);
    return true;
}
