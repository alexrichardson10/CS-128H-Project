use crate::backend::crypto::diffie_hellman::Keys;
use crate::backend::server::connection::Connection;

pub struct ClientHello {
    // empty intentionally
}

impl ClientHello {
    pub fn from(
        connection: &mut Connection, 
        bytes: &Vec<u8>, 
        position: &mut usize, 
        length: usize
    ) -> ClientHello {
        connection.transcript.extend(
            bytes[*position..(*position + length + 4)].to_vec()
        );

        *position += 4;

        // this is from the legacy version
        *position += 2;

        // from the random
        *position += 32;

        let legacy_length: usize = bytes[*position] as usize;
        *position += 1;
        connection.legacy_session_id = bytes[*position..*position + legacy_length].to_vec();
        *position += legacy_length;

        let cypher_suites_length: usize =
            (bytes[*position] as usize * 256) + bytes[*position + 1] as usize;
        *position += 2;

        // todo: cypher_suites
        *position += cypher_suites_length;

        let legacy_compression_methods_length: usize = bytes[*position] as usize;
        *position += 1;

        // todo: legacy compression methods
        *position += legacy_compression_methods_length;

        let extensions_length: usize =
            (bytes[*position] as usize * 256) + bytes[*position + 1] as usize;
        *position += 2;
        let extensions_end: usize = *position + extensions_length;

        while *position < extensions_end {
            let extension_type: u16 =
                (bytes[*position] as u16 * 256) + bytes[*position + 1] as u16;
            *position += 2;

            let extension_length: u16 =
                (bytes[*position] as u16 * 256) + bytes[*position + 1] as u16;
            *position += 2;

            // key_share
            if extension_type == 0x33 {
                let shares_length: u16 =
                    (bytes[*position] as u16 * 256) + bytes[*position + 1] as u16;
                *position += 2;

                let shares_end: usize = *position + shares_length as usize;

                while *position < shares_end {
                    let group: u16 =
                        (bytes[*position] as u16 * 256) + bytes[*position + 1] as u16;
                    *position += 2;

                    let key_length: u16 =
                        (bytes[*position] as u16 * 256) + bytes[*position + 1] as u16;
                    *position += 2;

                    if group == 0x001d {
                        if connection.keys.public_key.is_none() {
                            connection.keys = Keys::new();
                        }

                        connection.keys.calculate_shared_secret(
                            bytes[*position..*position + key_length as usize].to_vec(),
                        );
                    }

                    *position += key_length as usize;
                }
            }

            else {

                *position += extension_length as usize;
            }
        }

        // Wow, definitely parsed correctly. A++++ quality, going to push it to main :)
        // THIS IS BEING USED TO DETERMINE WHETHER THE FIRST PHASE OF CONNECTION IS DONE
        // PROPERLY. PROBABLY BAD
        if connection.current_state < 1 {
            connection.current_state = 1
        }
        
        ClientHello {}
    }
}