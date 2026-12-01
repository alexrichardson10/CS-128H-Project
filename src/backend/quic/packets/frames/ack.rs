use crate::backend::quic::packets::utils::{encode_variable_length_integer};
use crate::backend::server::connection::{Connection, PacketNumbers};
use crate::backend::utils::Serialize;
/*
ACK Frame {
  Type (i) = 0x02..0x03,
  Largest Acknowledged (i),
  ACK Delay (i),
  ACK Range Count (i),
  First ACK Range (i),
  ACK Range (..) ...,
  [ECN Counts (..)],
}
 */

#[derive(Debug, Clone)]
pub struct Ack {
    ack_type: u8,
    largest_acknowledged: u64,
    ack_delay: u64,
    ack_range_count: u64,
    first_ack_range: u64,
    ack_ranges: Vec<(u64, u64)>,

    ect0_count: Option<u64>,
    ect1_count: Option<u64>,
    ecn_ce_count: Option<u64>,
}

impl Ack {
    pub fn new(connection: &Connection) -> Ack {
        let mut ack_range_count: u64 = 0;
        let mut ack_ranges: Vec<(u64, u64)> = Vec::new();
        let mut prev_seen: u64 = 0;
        let mut run: u64 = 0;
        let mut gap: u64 = 0;

        for num in connection.packet_numbers.packets_received.clone().iter().rev() {
            if run == 0 && gap == 0 {
                run += 1;
                prev_seen = *num;
                continue;
            }

            if *num + 1 == prev_seen {
                prev_seen = *num;
                run += 1;
                continue;
            } else {
                ack_range_count += 1;
                ack_ranges.push((gap, run - 1));
                gap = prev_seen - *num - 2;
                run = 1;
                prev_seen = *num;
            }
        }

        if run != 0 {
            ack_range_count += 1;
            ack_ranges.push((gap, run - 1));
        }

        (_, run) = ack_ranges.remove(0);
        ack_range_count -= 1;
        let first_ack_range: u64 = run;

        let ack_type: u8 = 0x02;
        let largest_acknowledged: u64 = connection.packet_numbers.highest_received.clone().unwrap();
        let ack_delay: u64 = 0;

        let ect0_count: Option<u64> = None;
        let ect1_count: Option<u64> = None;
        let ecn_ce_count: Option<u64> = None;

        Ack {
            ack_type,
            largest_acknowledged,
            ack_delay,
            ack_range_count,
            first_ack_range,
            ack_ranges,

            ect0_count,
            ect1_count,
            ecn_ce_count,
        }
    }
}

impl Serialize for Ack { 
    fn serialize(&self) -> Vec<u8> {
        let mut result: Vec<u8> = Vec::new();

        result.push(self.ack_type);
        result.extend(
            encode_variable_length_integer(8, self.largest_acknowledged).unwrap()
        );
        result.extend(
            encode_variable_length_integer(8, self.ack_delay).unwrap()
        );
        result.extend(
            encode_variable_length_integer(8, self.ack_range_count).unwrap()
        );
        result.extend(
            encode_variable_length_integer(8, self.first_ack_range).unwrap()
        );
        for (gap, run) in &self.ack_ranges {
            result.extend(
                encode_variable_length_integer(8, *gap).unwrap()
            );
            result.extend(
                encode_variable_length_integer(8, *run).unwrap()
            );
        }

        result
    }
}