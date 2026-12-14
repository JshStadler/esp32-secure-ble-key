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
  assert(!p.permitted(14999,false) && p.permitted(15000,false));
  assert(!p.permitted(15000,true));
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
  assert(!p.permitted(362499,false) && p.permitted(362500,false));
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
  std::puts("Car presence filtering, timing, pauses, stale state and opt-out passed");
}
