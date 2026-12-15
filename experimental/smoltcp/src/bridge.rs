//! Bounded IP device and production multi-socket JNI bridge.
//! The historical single-connection test API is compiled only on non-Android hosts.
use std::{cell::RefCell, collections::VecDeque, panic::{catch_unwind, AssertUnwindSafe}};
use smoltcp::{iface::{Config,Interface,SocketSet,SocketHandle},phy::{Device,DeviceCapabilities,Medium,RxToken,TxToken},socket::tcp,time::Instant,wire::{HardwareAddress,IpAddress,IpCidr}};
use jni::{JNIEnv,objects::{JClass,JByteArray},sys::{jint,jlong,jbyteArray}};
const MTU:usize=1500;
const QUEUE:usize=16;
#[derive(Default)]
struct Wire { rx:VecDeque<Vec<u8>>, tx:VecDeque<Vec<u8>> }
struct Rx(Vec<u8>);
struct Tx<'a>(&'a mut VecDeque<Vec<u8>>);
impl RxToken for Rx {fn consume<R,F>(self,f:F)->R where F:FnOnce(&[u8])->R {f(&self.0)}}
impl TxToken for Tx<'_> {fn consume<R,F>(self,len:usize,f:F)->R where F:FnOnce(&mut[u8])->R {let mut data=vec![0;len];let result=f(&mut data);if len<=MTU&&self.0.len()<QUEUE {self.0.push_back(data);}result}}
impl Device for Wire {
    type RxToken<'a> = Rx where Self:'a;
    type TxToken<'a> = Tx<'a> where Self:'a;
    fn receive(&mut self,_:Instant)->Option<(Rx,Tx<'_>)>{if self.tx.len()>=QUEUE{return None;}Some((Rx(self.rx.pop_front()?),Tx(&mut self.tx)))}
    fn transmit(&mut self,_:Instant)->Option<Tx<'_>>{if self.tx.len()>=QUEUE{None}else{Some(Tx(&mut self.tx))}}
    fn capabilities(&self)->DeviceCapabilities{let mut c=DeviceCapabilities::default();c.medium=Medium::Ip;c.max_transmission_unit=MTU;c.max_burst_size=Some(QUEUE);c}
}
fn run<T>(f:impl FnOnce()->Result<T,()>)->Result<T,()>{catch_unwind(AssertUnwindSafe(f)).map_err(|_|())?}
fn input(env:&JNIEnv<'_>,data:&JByteArray<'_>,max:usize)->Result<Vec<u8>,()>{if data.is_null(){return Err(());}let len=env.get_array_length(data).map_err(|_|())?;if len<=0||len as usize>max{return Err(());}env.convert_byte_array(data).map_err(|_|())}
fn output(env:&JNIEnv<'_>,result:Result<Vec<u8>,()>)->jbyteArray{match result{Ok(data)=>env.byte_array_from_slice(&data).map(|a|a.into_raw()).unwrap_or(std::ptr::null_mut()),Err(())=>std::ptr::null_mut()}}

#[cfg(not(target_os = "android"))]
mod host_prototype {
    use super::*;
    struct Engine {wire:Wire,iface:Interface,sockets:SocketSet<'static>,handle:SocketHandle,now:i64}
    impl Engine {
        fn new(family:i32,seed:u64)->Result<Self,()> {
            let (ip,prefix)=match family{4=>(IpAddress::v4(10,231,0,2),24),6=>(IpAddress::v6(0xfd42,0x4250,0,0,0,0,0,2),64),_=>return Err(())};
            let mut wire=Wire::default();let mut cfg=Config::new(HardwareAddress::Ip);cfg.random_seed=seed;
            let mut iface=Interface::new(cfg,&mut wire,Instant::from_millis(0));iface.update_ip_addrs(|a|{a.push(IpCidr::new(ip,prefix)).expect("single address");});
            let mut sockets=SocketSet::new(vec![]);let mut socket=tcp::Socket::new(tcp::SocketBuffer::new(vec![0;4096]),tcp::SocketBuffer::new(vec![0;4096]));
            socket.listen((ip,53)).map_err(|_|())?;let handle=sockets.add(socket);Ok(Self{wire,iface,sockets,handle,now:0})
        }
        fn offer(&mut self,data:Vec<u8>)->bool{if data.is_empty()||data.len()>MTU||self.wire.rx.len()>=QUEUE{return false;}self.wire.rx.push_back(data);true}
        fn poll(&mut self,now:i64)->Result<(),()>{if now<self.now||now>i64::MAX/1000{return Err(());}self.now=now;self.iface.poll(Instant::from_millis(now),&mut self.wire,&mut self.sockets);Ok(())}
        fn read(&mut self)->Result<Vec<u8>,()>{let s=self.sockets.get_mut::<tcp::Socket>(self.handle);if !s.can_recv(){return Ok(vec![]);}let mut data=vec![0;4096];let n=s.recv_slice(&mut data).map_err(|_|())?;data.truncate(n);Ok(data)}
        fn state(&self)->i32 {match self.sockets.get::<tcp::Socket>(self.handle).state(){tcp::State::Listen|tcp::State::SynReceived=>0,tcp::State::Established=>1,tcp::State::CloseWait=>2,_=>3}}
        fn abort(&mut self){self.sockets.get_mut::<tcp::Socket>(self.handle).abort();}
        fn write(&mut self,data:&[u8])->Result<usize,()>{let s=self.sockets.get_mut::<tcp::Socket>(self.handle);if !s.can_send(){return Ok(0);}s.send_slice(data).map_err(|_|())}
    }
    // Thread-local ownership avoids sharing native pointers across JNI calls.
    thread_local!{static ENGINE:RefCell<Option<Engine>>=const{RefCell::new(None)};}
    fn with_engine<T>(f:impl FnOnce(&mut Engine)->Result<T,()>)->Result<T,()>{ENGINE.with(|slot|f(slot.borrow_mut().as_mut().ok_or(())?))}
    #[no_mangle] pub extern "system" fn Java_fr_bloquepub_experimental_NativeTcp_start(_env:JNIEnv,_class:JClass,family:jint,seed:jlong)->jint{run(||ENGINE.with(|slot|{let mut s=slot.borrow_mut();if s.is_some(){return Err(());}*s=Some(Engine::new(family,seed as u64)?);Ok(0)})).unwrap_or(-1)}
    #[no_mangle] pub extern "system" fn Java_fr_bloquepub_experimental_NativeTcp_stop(_env:JNIEnv,_class:JClass)->jint{run(||ENGINE.with(|slot|{slot.borrow_mut().take();Ok(0)})).unwrap_or(-1)}
    #[no_mangle] pub extern "system" fn Java_fr_bloquepub_experimental_NativeTcp_offer(env:JNIEnv,_class:JClass,data:JByteArray)->jint{run(||{let d=input(&env,&data,MTU)?;with_engine(|e|Ok(if e.offer(d){1}else{0}))}).unwrap_or(-1)}
    #[no_mangle] pub extern "system" fn Java_fr_bloquepub_experimental_NativeTcp_poll(_env:JNIEnv,_class:JClass,now:jlong)->jint{run(||with_engine(|e|{e.poll(now)?;Ok(0)})).unwrap_or(-1)}
    #[no_mangle] pub extern "system" fn Java_fr_bloquepub_experimental_NativeTcp_take(env:JNIEnv,_class:JClass)->jbyteArray{output(&env,run(||with_engine(|e|Ok(e.wire.tx.pop_front().unwrap_or_default()))))}
    #[no_mangle] pub extern "system" fn Java_fr_bloquepub_experimental_NativeTcp_read(env:JNIEnv,_class:JClass)->jbyteArray{output(&env,run(||with_engine(Engine::read)))}
    #[no_mangle] pub extern "system" fn Java_fr_bloquepub_experimental_NativeTcp_write(env:JNIEnv,_class:JClass,data:JByteArray)->jint{run(||{let d=input(&env,&data,4096)?;with_engine(|e|Ok(e.write(&d)? as jint))}).unwrap_or(-1)}
    #[no_mangle] pub extern "system" fn Java_fr_bloquepub_experimental_NativeTcp_selfTest(_env:JNIEnv,_class:JClass,family:jint)->jint{run(||{let ip=match family{4=>IpAddress::v4(10,231,0,2),6=>IpAddress::v6(0xfd42,0x4250,0,0,0,0,0,2),_=>return Err(())};crate::exercise(ip).map_err(|_|())?;Ok(0)}).unwrap_or(-1)}
    #[cfg(test)] mod tests {use super::*;#[test]fn queue_and_time(){let mut e=Engine::new(4,123).unwrap();for _ in 0..QUEUE{assert!(e.offer(vec![0;20]));}assert!(!e.offer(vec![0;20]));assert!(!e.offer(vec![0;1501]));e.poll(10).unwrap();assert!(e.poll(9).is_err());assert!(Engine::new(5,1).is_err());}}

    #[no_mangle] pub extern "system" fn Java_fr_bloquepub_experimental_NativeTcp_state(_env:JNIEnv,_class:JClass)->jint{run(||with_engine(|e|Ok(e.state()))).unwrap_or(-1)}
    #[no_mangle] pub extern "system" fn Java_fr_bloquepub_experimental_NativeTcp_abort(_env:JNIEnv,_class:JClass)->jint{run(||with_engine(|e|{e.abort();Ok(0)})).unwrap_or(-1)}

    #[cfg(test)] mod lifecycle_tests {
        use super::*;
        #[test] fn abort_is_terminal_for_one_shot_engine() {
            for family in [4,6] {
                let mut e=Engine::new(family,456).unwrap();
                assert_eq!(e.state(),0);
                e.abort();
                assert_eq!(e.state(),3);
                e.poll(1).unwrap();
                assert_eq!(e.state(),3);
                assert_eq!(e.write(&[1,2]).unwrap(),0);
            }
        }
    }

}

// Independently gated multi-socket engine, four slots per family/owner thread.
const MULTI_SLOTS:usize=4;
struct MultiEngine { wire:Wire, iface:Interface, sockets:SocketSet<'static>, handles:Vec<SocketHandle>, ip:IpAddress, now:i64 }
impl MultiEngine {
    fn new(family:i32,seed:u64)->Result<Self,()> {
        let (ip,prefix)=match family{4=>(IpAddress::v4(10,231,0,2),24),6=>(IpAddress::v6(0xfd42,0x4250,0,0,0,0,0,2),64),_=>return Err(())};
        let mut wire=Wire::default();let mut cfg=Config::new(HardwareAddress::Ip);cfg.random_seed=seed;
        let mut iface=Interface::new(cfg,&mut wire,Instant::from_millis(0));iface.update_ip_addrs(|a|{a.push(IpCidr::new(ip,prefix)).expect("single address");});
        let mut sockets=SocketSet::new(vec![]);let mut handles=Vec::with_capacity(MULTI_SLOTS);
        for _ in 0..MULTI_SLOTS {
            let mut socket=tcp::Socket::new(tcp::SocketBuffer::new(vec![0;4096]),tcp::SocketBuffer::new(vec![0;4096]));
            socket.set_timeout(Some(smoltcp::time::Duration::from_secs(30)));
            socket.listen((ip,53)).map_err(|_|())?;handles.push(sockets.add(socket));
        }
        Ok(Self{wire,iface,sockets,handles,ip,now:0})
    }
    fn socket(&mut self,slot:i32)->Result<&mut tcp::Socket<'static>,()> {let h=*self.handles.get(slot as usize).ok_or(())?;Ok(self.sockets.get_mut::<tcp::Socket>(h))}
    fn offer(&mut self,data:Vec<u8>)->bool{if data.is_empty()||data.len()>MTU||self.wire.rx.len()>=QUEUE{return false;}self.wire.rx.push_back(data);true}
    fn poll(&mut self,now:i64)->Result<(),()>{if now<self.now||now>i64::MAX/1000{return Err(());}self.now=now;self.iface.poll(Instant::from_millis(now),&mut self.wire,&mut self.sockets);Ok(())}
    fn state(&mut self,slot:i32)->Result<i32,()>{Ok(match self.socket(slot)?.state(){tcp::State::Listen=>0,tcp::State::Established=>1,tcp::State::CloseWait=>2,tcp::State::Closed=>3,_=>4})}
    fn read(&mut self,slot:i32)->Result<Vec<u8>,()>{
        let s=self.socket(slot)?;
        if !s.can_recv(){return Ok(Vec::new());}
        // Allocate only the contiguous bytes actually returned by the receive ring.
        // A wrapped ring is consumed on subsequent reads, as allowed by TCP framing.
        s.recv(|available|{
            let n=available.len().min(4096);
            (n,available[..n].to_vec())
        }).map_err(|_|())
    }
    fn write(&mut self,slot:i32,data:&[u8])->Result<usize,()>{let s=self.socket(slot)?;if !s.can_send(){return Ok(0);}s.send_slice(data).map_err(|_|())}
    fn relisten(&mut self,slot:i32)->Result<(),()>{let ip=self.ip;let s=self.socket(slot)?;if s.state()!=tcp::State::Closed{return Err(());}s.listen((ip,53)).map_err(|_|())}
}
thread_local!{static MULTI:RefCell<Option<MultiEngine>>=const{RefCell::new(None)};}
fn with_multi<T>(f:impl FnOnce(&mut MultiEngine)->Result<T,()>)->Result<T,()>{MULTI.with(|slot|f(slot.borrow_mut().as_mut().ok_or(())?))}
#[no_mangle] pub extern "system" fn Java_fr_bloquepub_app_MultiTcp_start(_env:JNIEnv,_class:JClass,family:jint,seed:jlong)->jint{run(||MULTI.with(|slot|{let mut s=slot.borrow_mut();if s.is_some(){return Err(());}*s=Some(MultiEngine::new(family,seed as u64)?);Ok(0)})).unwrap_or(-1)}
#[no_mangle] pub extern "system" fn Java_fr_bloquepub_app_MultiTcp_stop(_env:JNIEnv,_class:JClass)->jint{run(||MULTI.with(|slot|{slot.borrow_mut().take();Ok(0)})).unwrap_or(-1)}
#[no_mangle] pub extern "system" fn Java_fr_bloquepub_app_MultiTcp_offer(env:JNIEnv,_class:JClass,data:JByteArray)->jint{run(||{let d=input(&env,&data,MTU)?;with_multi(|e|Ok(if e.offer(d){1}else{0}))}).unwrap_or(-1)}
#[no_mangle] pub extern "system" fn Java_fr_bloquepub_app_MultiTcp_poll(_env:JNIEnv,_class:JClass,now:jlong)->jint{run(||with_multi(|e|{e.poll(now)?;Ok(0)})).unwrap_or(-1)}
#[no_mangle] pub extern "system" fn Java_fr_bloquepub_app_MultiTcp_take(env:JNIEnv,_class:JClass)->jbyteArray{output(&env,run(||with_multi(|e|Ok(e.wire.tx.pop_front().unwrap_or_default()))))}
#[no_mangle] pub extern "system" fn Java_fr_bloquepub_app_MultiTcp_state(_env:JNIEnv,_class:JClass,slot:jint)->jint{run(||with_multi(|e|e.state(slot))).unwrap_or(-1)}
#[no_mangle] pub extern "system" fn Java_fr_bloquepub_app_MultiTcp_read(env:JNIEnv,_class:JClass,slot:jint)->jbyteArray{output(&env,run(||with_multi(|e|e.read(slot))))}
#[no_mangle] pub extern "system" fn Java_fr_bloquepub_app_MultiTcp_write(env:JNIEnv,_class:JClass,slot:jint,data:JByteArray)->jint{run(||{let d=input(&env,&data,4096)?;with_multi(|e|Ok(e.write(slot,&d)? as jint))}).unwrap_or(-1)}
#[no_mangle] pub extern "system" fn Java_fr_bloquepub_app_MultiTcp_abort(_env:JNIEnv,_class:JClass,slot:jint)->jint{run(||with_multi(|e|{e.socket(slot)?.abort();Ok(0)})).unwrap_or(-1)}
#[no_mangle] pub extern "system" fn Java_fr_bloquepub_app_MultiTcp_relisten(_env:JNIEnv,_class:JClass,slot:jint)->jint{run(||with_multi(|e|{e.relisten(slot)?;Ok(0)})).unwrap_or(-1)}
#[no_mangle] pub extern "system" fn Java_fr_bloquepub_app_MultiTcp_finish(_env:JNIEnv,_class:JClass,slot:jint)->jint{run(||with_multi(|e|{let s=e.socket(slot)?;if s.state()!=tcp::State::CloseWait{return Err(());}s.close();Ok(0)})).unwrap_or(-1)}

#[cfg(test)] mod multi_tests {
    use super::*;
    fn exchange(family:i32) {
        let mut server=MultiEngine::new(family,13).unwrap();
        let client_ip=if family==4 {IpAddress::v4(10,231,0,1)}else{IpAddress::v6(0xfd42,0x4250,0,0,0,0,0,1)};
        let mut wire=Wire::default();let mut config=Config::new(HardwareAddress::Ip);config.random_seed=27;
        let mut iface=Interface::new(config,&mut wire,Instant::from_millis(0));
        iface.update_ip_addrs(|a|a.push(IpCidr::new(client_ip,if family==4{24}else{64})).unwrap());
        let mut sockets=SocketSet::new(vec![]);let mut clients=Vec::new();
        for i in 0..MULTI_SLOTS {
            let h=sockets.add(tcp::Socket::new(tcp::SocketBuffer::new(vec![0;4096]),tcp::SocketBuffer::new(vec![0;4096])));
            sockets.get_mut::<tcp::Socket>(h).connect(iface.context(),(server.ip,53),40000+i as u16).unwrap();clients.push(h);
        }
        let mut sent=[false;MULTI_SLOTS];let mut received=[false;MULTI_SLOTS];let mut seen=[false;MULTI_SLOTS];let mut echo_pending=[None;MULTI_SLOTS];
        for tick in 0..10000i64 {
            iface.poll(Instant::from_millis(tick),&mut wire,&mut sockets);
            while let Some(p)=wire.tx.pop_front(){assert!(server.offer(p));}
            server.poll(tick).unwrap();while let Some(p)=server.wire.tx.pop_front(){wire.rx.push_back(p);}
            for i in 0..MULTI_SLOTS {
                let c=sockets.get_mut::<tcp::Socket>(clients[i]);
                if c.can_send()&&!sent[i]{assert_eq!(c.send_slice(&[i as u8+1]).unwrap(),1);sent[i]=true;}
                if c.can_recv()&&!received[i]{let mut b=[0u8];assert_eq!(c.recv_slice(&mut b).unwrap(),1);assert_eq!(b[0],i as u8+1);received[i]=true;}
                let b=server.read(i as i32).unwrap();if !b.is_empty(){assert_eq!(b.len(),1);let j=b[0] as usize-1;assert!(!seen[j]);seen[j]=true;echo_pending[i]=Some(b[0]);}
                if let Some(b)=echo_pending[i]{if server.write(i as i32,&[b]).unwrap()==1{echo_pending[i]=None;}}
            }
            if received.iter().all(|v|*v){assert!(seen.iter().all(|v|*v));for i in 0..MULTI_SLOTS{server.socket(i as i32).unwrap().abort();}server.poll(tick+1).unwrap();for i in 0..MULTI_SLOTS{assert_eq!(server.state(i as i32).unwrap(),3);server.relisten(i as i32).unwrap();assert_eq!(server.state(i as i32).unwrap(),0);}return;}
        }
        panic!("multi-socket poll budget exhausted");
    }
    #[test] fn empty_reads_do_not_allocate(){
        for family in [4,6] {
            let mut e=MultiEngine::new(family,7).unwrap();
            for _ in 0..1000 {
                for slot in 0..MULTI_SLOTS {
                    let bytes=e.read(slot as i32).unwrap();
                    assert!(bytes.is_empty());
                    assert_eq!(bytes.capacity(),0);
                }
            }
        }
    }
    #[test] fn four_ipv4(){exchange(4);}
    #[test] fn four_ipv6(){exchange(6);}
    #[test] fn invalid_slot_and_relisten(){let mut e=MultiEngine::new(4,4).unwrap();assert!(e.state(-1).is_err());assert!(e.state(4).is_err());assert!(e.relisten(0).is_err());}
}
