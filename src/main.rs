/*
 * ===================================================
 * Rust Packet Sniffer (v1) - Interactive Tool
 * ===================================================
 *
 * This program is an interactive tool that:
 * 1. Lists all available network devices.
 * 2. Asks the user to choose one.
 * 3. Sniffs packets on that device.
 * 4. Parses the packets down to the TCP/IP level.
 * 5. Prints the "5-tuple" (Source/Dest IP, Source/Dest Port).
 *
 * This version is fully documented for educational purposes.
 */

// --- STANDARD LIBRARY IMPORTS ---

// `std::error::Error` is a generic trait for any kind of error
use std::error::Error;
// `std::io` is for input/output, specifically:
// - `io::stdin()`: To read from the keyboard
// - `io::stdout()`: To get a handle to the console
// - `Write`: A "trait" that gives `stdout()` the `.flush()` method
use std::io::{self, Write};

// --- PCAP CRATE IMPORTS ---

// `pcap::Error` is renamed to `PcapError` to avoid a name conflict
// with `std::error::Error`.
use pcap::{Capture, Device, Error as PcapError};

// --- PNET CRATE IMPORTS ---

// `IpNextHeaderProtocols` gives us constants like `::Tcp` and `::Udp`
use pnet::packet::ip::IpNextHeaderProtocols;
// `EtherTypes` gives us constants for Layer 3 protocols, like `::Ipv4`
use pnet::packet::ethernet::{EtherTypes, EthernetPacket};
// `Ipv4Packet` is a struct that can parse a raw IPv4 packet
use pnet::packet::ipv4::Ipv4Packet;
// `Packet` is a "trait" (an interface) that provides common methods
// like `.payload()` to all packet types.
use pnet::packet::Packet;
// `TcpPacket` is a struct that can parse a raw TCP packet
use pnet::packet::tcp::TcpPacket;

/// This is the main entry point of our application.
///
/// It returns a `Result` type.
/// - `()`: The "unit type", meaning "nothing" (on success).
/// - `Box<dyn Error>`: A "boxed, dynamic Error". This is a
///   generic error type that can hold *any* kind of error
///   that might happen (e.g., a PcapError, an IoError, etc.).
fn main() -> Result<(), Box<dyn Error>> {
    
    // --- 1. GET AND LIST DEVICES ---

    // Get a list of all network devices on this machine.
    // The `?` operator will automatically return any `PcapError` if this fails.
    let all_devices = Device::list()?;
    
    println!("Available devices:");
    // We loop through the list, and `.enumerate()` gives us an
    // index `i` (0, 1, 2...) along with each `device`.
    for (i, device) in all_devices.iter().enumerate() {
        // We print `i + 1` to show a human-friendly list (starting at 1).
        println!("{}. {} ({})", 
            i + 1, // Start numbering at 1
            device.name,
            // `device.desc` is an `Option<String>`.
            // `.unwrap_or()` is a clean way to handle this:
            // - If it's `Some(desc)`, it uses that.
            // - If it's `None`, it uses our default string.
            device.desc.clone().unwrap_or("No description".to_string())
        );
    }

    // --- 2. GET USER INPUT ---

    print!("\nPlease select a device (e.g., 1): ");
    // `print!` (unlike `println!`) doesn't add a newline or flush.
    // We must manually `.flush()` stdout to make sure the prompt appears
    // *before* the program waits for input.
    io::stdout().flush()?; // This can return an `io::Error`

    // Create a new, empty, *mutable* string to hold the user's input.
    let mut choice = String::new();

    // `io::stdin()` gets a handle to the keyboard.
    // `.read_line()` reads text until the user hits Enter.
    // It requires a *mutable reference* (`&mut`) to our string
    // so it can put the text inside it.
    io::stdin().read_line(&mut choice)?; // This can also return an `io::Error`

    // --- 3. PARSE USER INPUT ---

    // The `choice` variable now contains something like "1\n".
    // We need to clean and parse it.
    let choice_num: usize = choice
        .trim()     // 1. `.trim()`: Removes whitespace ("1\n" -> "1")
        .parse()?   // 2. `.parse()`: Converts the string "1" to a number.
                    //    It's generic, but Rust infers we want `usize`
                    //    from our type annotation (`: usize`).
                    //    The `?` handles errors if the user typed "hello".
    ;

    // `devices.get()` is the *safe* way to get an item from a list.
    // It returns an `Option<&Device>`:
    // - `Some(device)` if the index is valid.
    // - `None` if the index is out of bounds (e.g., user chose 99).
    // We use `choice_num - 1` because our list is 1-based, but
    // the list's index is 0-based.
    let chosen_device = all_devices.get(choice_num - 1);

    // --- 4. MATCH ON THE CHOSEN DEVICE ---

    // We `match` on our `Option<&Device>`.
    // This *forces* us to handle both the success and failure cases.
    match chosen_device {
        // --- HAPPY PATH: We found the device ---
        Some(device) => {
            println!("\nSniffing on device: {}", device.name);
            
            // 4a. Open the chosen device
            // We `.clone()` the device descriptor to create an owned copy.
            // `.open()` creates the active capture handle.
            // `?` handles any `PcapError` (e.g., "Permission denied").
            let mut cap = device.clone().open()?;
            
            println!("Starting capture loop. Press Ctrl+C to stop.");
            
            // 4b. Start the main packet loop
            loop {
                // `cap.next_packet()` waits for the next packet to arrive.
                // `?` handles any errors during capture.
                let packet = cap.next_packet()?;

                // --- 4c. START PARSING (Layer 2: Ethernet) ---
                // `EthernetPacket::new()` tries to parse the raw packet data.
                // It returns `Some(packet)` on success and `None` on failure.
                // `if let Some(...)` is a clean way to handle only the `Some` case.
                if let Some(ethernet_packet) = EthernetPacket::new(packet.data) {
                    
                    // --- 4d. PARSE (Layer 3: IPv4) ---
                    // We check if the Ethernet frame's "ethertype" is IPv4.
                    if ethernet_packet.get_ethertype() == EtherTypes::Ipv4 {
                        
                        // If so, we parse its payload as an IPv4 packet.
                        if let Some(ipv4_packet) = Ipv4Packet::new(ethernet_packet.payload()) {
                            
                            // --- 4e. PARSE (Layer 4: TCP) ---
                            // We check if the IPv4 packet's protocol is TCP.
                            if ipv4_packet.get_next_level_protocol() == IpNextHeaderProtocols::Tcp {
                                
                                // If so, we parse its payload as a TCP packet.
                                if let Some(tcp_packet) = TcpPacket::new(ipv4_packet.payload()) {
                                    
                                    // --- 4f. SUCCESS! ---
                                    // We have a TCP/IP packet. Print the "5-tuple".
                                    // This is the data you will feed to your AI.
                                    println!(
                                        "TCP Packet: {}:{} -> {}:{}",
                                        ipv4_packet.get_source(),       // Source IP
                                        tcp_packet.get_source(),   // Source Port
                                        ipv4_packet.get_destination(),    // Dest IP
                                        tcp_packet.get_destination() // Dest Port
                                    );
                                }
                            }
                        }
                    }
                }
            } // Loop ends here (but Ctrl+C stops it)
        },
        // --- FAILURE PATH: Device not found (e.g., bad number) ---
        None => {
            // `eprintln!` prints to "standard error", which is best practice for errors.
            eprintln!("\nInvalid selection ({}). Please run the program again.", choice.trim());
        }
    }

    // This line is only reached if the user chose 'None'.
    // If they chose 'Some', the program is in an infinite `loop {}`.
    // This `Ok(())` makes our `main` function's return type valid.
    Ok(())
}

