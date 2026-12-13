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
  p.tick(16000,true);
  p.observe(16001,"AA:BB:CC:DD:EE:FA",-55);
  assert(p.last_seen() < 0);
  p.observe(17000,car,-75);
  p.observe(17200,car,-75);
  assert(p.state()==CarPresence::UNKNOWN);
  p.observe(18000,car,-55);
  assert(p.state()==CarPresence::HOME && p.signal(18000)==-70);
  p.pause(19000);
  assert(!p.permitted(26999,false) && p.permitted(27000,false));
  p.tick(20000,false);
  assert(p.state()==CarPresence::HOME && p.status()=="Paused");
  p.tick(318000,false);
  assert(p.state()==CarPresence::UNKNOWN && p.signal(318000)==127);
  for (int t=320000;t<620000;t+=2000) p.tick(t,true);
  assert(p.state()==CarPresence::UNKNOWN);
  p.tick(620000,true);
  assert(p.state()==CarPresence::AWAY);
  p.observe(621000,car,-50);
  p.observe(712000,car,-50);
  assert(p.state()==CarPresence::AWAY);
  p.observe(713000,car,-50);
  assert(p.state()==CarPresence::HOME);
  p.enable(false);
  assert(p.state()==CarPresence::UNKNOWN && p.last_seen()<0 && !p.can_scan());
  p.enable(true);
  assert(p.can_scan());
  constexpr int64_t day50 = 4320000000LL;
  p.tick(day50,true);
  p.observe(day50,car,-70);
  p.observe(day50+1000,car,-70);
  p.tick(day50+2000,true);
  for (int t=4000;t<=200000;t+=2000) p.tick(day50+t,true);
  p.pause(day50+200000);
  p.tick(day50+400000,false);
  for (int t=408000;t<510000;t+=2000) p.tick(day50+t,true);
  assert(p.state()==CarPresence::HOME);
  p.tick(day50+510000,true);
  assert(p.state()==CarPresence::AWAY);
  std::puts("Car presence filtering, timing, pauses, stale state and opt-out passed");
}
