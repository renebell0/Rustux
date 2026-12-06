use wrappers_rs::port::Rwsem;
fn main() {
    let mut rs = Rwsem::new();
    println!(
        "start count{} fw{} hint{}",
        rs.count, rs.first_waiter, rs.reader_owned_hint
    );
    let mut r = rs.down_read(1);
    println!(
        "rd1 r{} count{} fw{} hint{}",
        r, rs.count, rs.first_waiter, rs.reader_owned_hint
    );
    r = rs.down_read(2);
    println!(
        "rd2 r{} count{} fw{} hint{}",
        r, rs.count, rs.first_waiter, rs.reader_owned_hint
    );
    r = rs.up_read();
    println!(
        "upr1 r{} count{} fw{} hint{}",
        r, rs.count, rs.first_waiter, rs.reader_owned_hint
    );
    r = rs.up_read();
    println!(
        "upr2 r{} count{} fw{} hint{}",
        r, rs.count, rs.first_waiter, rs.reader_owned_hint
    );
    r = rs.down_write(3);
    println!(
        "wr3 r{} count{} fw{} hint{}",
        r, rs.count, rs.first_waiter, rs.reader_owned_hint
    );
    r = rs.up_write();
    println!(
        "upw3 r{} count{} fw{} hint{}",
        r, rs.count, rs.first_waiter, rs.reader_owned_hint
    );
}
