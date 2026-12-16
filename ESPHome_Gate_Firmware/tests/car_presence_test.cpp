#include "../car_presence_v3.h"
#include <cassert>
#include <cstdio>

int main() {
  constexpr auto car = "AA:BB:CC:DD:EE:FF";
  CarPresence p;
  for (auto invalid : {"", "00:00:00:00:00:00", "FF:FF:FF:FF:FF:FF",
                       "AA:BB:CC:DD:EE:X1", "AA-BB-CC-DD-EE-FF", "AA:BB"}) {
    p.configure(invalid, true);
    assert(!p.can_scan());
    p.observe(100, car, -60);
    assert(p.last_seen() < 0 && p.state() == CarPresence::UNKNOWN);
  }
  p.configure("aa:bb:cc:dd:ee:ff", true);
  assert(!p.permitted(14999,CarPresence::IDLE) && p.permitted(15000,CarPresence::IDLE));
  assert(!p.permitted(15000,CarPresence::PAUSED));
  assert(p.status(true) == "Checking" && p.matches(car));
  // An empty environment or invalid installation must not mean Away.
  auto miss = [&](int64_t t) {
    p.tick(t);
    assert(p.due(t));
    assert(!p.due(t+1000));
    p.complete(t+1000);
  };
  for (int i=0;i<26;i++) miss(16000+i*12000);
  assert(p.status(true)=="No car confirmed" && p.state()==CarPresence::UNKNOWN);
  p.observe(330000,"AA:BB:CC:DD:EE:FA",-55);
  assert(p.last_seen() < 0);
  p.observe(330000,car,-75);
  p.observe(330200,car,-75);
  assert(p.state()==CarPresence::UNKNOWN);
  p.observe(342000,car,-55);
  assert(p.state()==CarPresence::HOME && p.signal(342000)==-70);
  assert(p.due(354000));
  p.pause(354500);
  p.complete(355000);
  assert(!p.permitted(362499,CarPresence::IDLE) && p.permitted(362500,CarPresence::IDLE));
  assert(p.state()==CarPresence::HOME && p.status()=="Paused");
  // Discard incomplete, late, interrupted and repeated completion events.
  assert(p.due(366000));
  p.complete(366600);
  assert(p.due(378000));
  p.complete(382000);
  for(int i=0;i<24;i++) miss(390000+i*12000);
  p.complete(670000);
  assert(p.state()==CarPresence::HOME);
  miss(678000);
  assert(p.state()==CarPresence::AWAY);
  p.observe(690000,car,-50);
  p.observe(781000,car,-50);
  assert(p.state()==CarPresence::AWAY);
  p.observe(793000,car,-50);
  assert(p.state()==CarPresence::HOME);
  p.pause(794000);
  p.tick(1093000);
  assert(p.state()==CarPresence::UNKNOWN && p.signal(1093000)==127);
  p.enable(false);
  assert(!p.matches(car));
  assert(p.state()==CarPresence::UNKNOWN && p.last_seen()<0 && !p.can_scan());
  p.enable(true);
  assert(p.can_scan());
  constexpr int64_t day50 = 4320000000LL;
  assert(p.due(day50));
  p.observe(day50+100,car,-70);
  p.complete(day50+1000);
  assert(p.due(day50+12000));
  p.observe(day50+12900,car,-70);
  p.complete(day50+13000);
  for (int i=2;i<=25;i++) miss(day50+12000*i);
  assert(p.state()==CarPresence::HOME);
  miss(day50+12000*26);
  assert(p.state()==CarPresence::AWAY);
  // A new client must interrupt scans even if another session is ready.
  std::array<uint16_t,5> links{65535,65535,65535,65535,65535};
  std::array<bool,5> auth{}, closing{};
  auto mode = [&]() { return CarPresence::mode(links, auth, closing); };
  assert(mode() == CarPresence::IDLE);
  assert(CarPresence::window(mode()) == CarPresence::interval(mode()));
  links[1] = 0;
  assert(mode() == CarPresence::PAUSED);
  auth[1] = true;
  assert(mode() == CarPresence::SHARED);
  assert(CarPresence::window(mode()) * 4 == CarPresence::interval(mode()));
  assert(CarPresence::seconds(mode()) == 2);
  links[4] = 9;
  assert(mode() == CarPresence::PAUSED);
  auth[4] = true;
  assert(mode() == CarPresence::SHARED);
  closing[4] = true;
  assert(mode() == CarPresence::PAUSED);
  links[4] = 65535;
  CarPresence shared;
  shared.configure(car, true);
  shared.pause(16000);
  shared.pause(17000,2000); // A command cannot shorten the connection guard.
  assert(!shared.due(23999,mode()));
  for (int t : {24000,36000}) {
    assert(shared.due(t,mode()));
    shared.observe(t+100,car,-94);
    shared.complete(t+110); // Stop on first match.
    assert(!shared.due(t+11999,mode()));
  }
  assert(shared.state() == CarPresence::HOME);
  assert(shared.due(48000,mode()));
  shared.complete(49000); // Too short for a connected scan.
  assert(shared.due(60000,mode()));
  shared.pause(61950,2000);
  shared.complete(62000); // A command interrupted the scan.
  assert(!shared.permitted(63949,mode()) && shared.permitted(63950,mode()));
  for (int i=0; i<25; ++i) {
    const int t = 72000+i*12000;
    shared.tick(t);
    assert(shared.state() == CarPresence::HOME);
    assert(shared.due(t,mode()));
    shared.complete(t+2000);
  }
  assert(shared.state() == CarPresence::AWAY);
  const auto &connected = shared.stats(CarPresence::SHARED);
  assert(connected.hits == 2 && connected.misses == 25 && connected.interrupted == 2);
  assert(connected.mean_ms() == 100 && connected.mean_rssi() == -94);
  assert(shared.stats(CarPresence::IDLE).hits == 0);
  assert(shared.due(390000));
  shared.observe(390200,car,-96);
  shared.observe(390250,car,-100); // Duplicate does not skew the first sample.
  shared.complete(391000);
  assert(shared.due(402000));
  shared.observe(402400,car,-88);
  assert(shared.due(414000));
  assert(shared.due(426000)); // Lost completion.
  shared.complete(427000);
  const auto &idle = shared.stats(CarPresence::IDLE);
  assert(idle.hits == 2 && idle.misses == 1 && idle.interrupted == 1);
  assert(idle.mean_ms() == 300 && idle.mean_rssi() == -92 && idle.weakest == -96);
  shared.enable(false);
  assert(idle.hits == 0 && connected.hits == 0 && idle.mean_ms() == -1);
  std::puts("Car presence filtering, early stops, connected scanning and timeouts passed");
}
