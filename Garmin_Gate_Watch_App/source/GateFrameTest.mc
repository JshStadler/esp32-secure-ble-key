using Toybox.Test;

(:test)
function gateFrameTest(logger) {
    var handler = new BleHandler();
    handler._watchKey = "RK01-0123456789abcdef0123456789abcdef";
    handler._streamSeed = [141,173,201,38,47,39,31,210,65,62,208,109,176,2,40,92]b;
    var first = [0,0,1,203,237,69,207,34,196,61,251,83,5,181,36,86,155,138,9,194]b;
    handler.receiveGate([0,0,1,203,237,69,207,34,196,61,251,83,5,181,36,86,155,138,9,195]b);
    Test.assert(handler.needsSnapshot());
    handler._pendingCommand = CarKeyProfile.CMD_PRESS;
    Test.assert(!handler.needsSnapshot());
    handler._pendingCommand = null;
    handler.receiveGate(first);
    Test.assert(!handler.needsSnapshot());
    Test.assertEqual("Opening", handler._gateLabel);
    handler.receiveGate([0,0,2,189,239,89,220,175,82,251,70,231,229,188,7,29,92,191,250,15]b);
    handler.receiveGate(first);
    Test.assertEqual("Open", handler._gateLabel);
    return true;
}
