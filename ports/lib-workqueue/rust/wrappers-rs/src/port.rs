//! Rust port of the workqueue lifecycle-core extraction.

pub const WORK_STRUCT_PENDING: u64 = 1 << 0;
pub const WORK_STRUCT_INACTIVE: u64 = 1 << 1;
pub const WORK_STRUCT_PWQ: u64 = 1 << 2;
pub const MAXWORKS: usize = 64;

pub struct WorkStruct {
    pub data: u64,
    pub queued: bool,
}

pub struct Pool {
    pub worklist: Vec<usize>,
    pub nr_running: i32,
}

pub struct Pwq {
    pub nr_active: i32,
    pub max_active: i32,
    pub inactive: Vec<usize>,
    pub nr_in_flight: i32,
    pub nr_started: i32,
}

pub struct Wq {
    pub pool: Pool,
    pub pwq: Pwq,
    pub works: Vec<WorkStruct>,
}

impl Wq {
    pub fn new(max_active: i32) -> Self {
        Wq {
            pool: Pool {
                worklist: Vec::new(),
                nr_running: 0,
            },
            pwq: Pwq {
                nr_active: 0,
                max_active,
                inactive: Vec::new(),
                nr_in_flight: 0,
                nr_started: 0,
            },
            works: (0..MAXWORKS)
                .map(|_i| WorkStruct {
                    data: 0,
                    queued: false,
                })
                .collect(),
        }
    }

    fn work_grab_pending(&mut self, widx: usize) -> bool {
        if self.works[widx].data & WORK_STRUCT_PENDING != 0 {
            return false;
        }
        self.works[widx].data |= WORK_STRUCT_PENDING;
        true
    }

    fn insert_work(&mut self, widx: usize, inactive: bool) {
        self.works[widx].data |= WORK_STRUCT_PWQ;
        if inactive {
            self.pwq.inactive.push(widx);
        } else {
            self.pool.worklist.push(widx);
        }
        self.works[widx].queued = true;
        self.pwq.nr_in_flight += 1;
    }

    pub fn queue(&mut self, widx: usize) -> bool {
        if !self.work_grab_pending(widx) {
            return false;
        }
        if self.pwq.inactive.is_empty() && self.pwq.nr_active < self.pwq.max_active {
            self.pwq.nr_active += 1;
            self.insert_work(widx, false);
        } else {
            self.works[widx].data |= WORK_STRUCT_INACTIVE;
            self.insert_work(widx, true);
        }
        true
    }

    pub fn pop_work(&mut self) -> Option<usize> {
        if self.pool.worklist.is_empty() {
            return None;
        }
        let widx = self.pool.worklist.remove(0);
        self.works[widx].queued = false;
        self.works[widx].data &= !(WORK_STRUCT_PENDING | WORK_STRUCT_PWQ | WORK_STRUCT_INACTIVE);
        self.pwq.nr_started += 1;
        self.pool.nr_running += 1;
        Some(widx)
    }

    pub fn activate_first_inactive(&mut self) -> bool {
        if self.pwq.inactive.is_empty() {
            return false;
        }
        if self.pwq.nr_active >= self.pwq.max_active {
            return false;
        }
        let widx = self.pwq.inactive.remove(0);
        self.pwq.nr_active += 1;
        self.works[widx].data &= !WORK_STRUCT_INACTIVE;
        self.pool.worklist.push(widx);
        true
    }

    pub fn complete_work(&mut self) {
        self.pool.nr_running -= 1;
        self.pwq.nr_active -= 1;
        self.pwq.nr_in_flight -= 1;
        self.activate_first_inactive();
    }
}
