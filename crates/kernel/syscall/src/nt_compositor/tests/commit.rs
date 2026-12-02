use super::*;
#[test]
fn commit_is_an_empty_kernel_record_naming_one_window(){
    assert_eq!(Opcode::decode(10),Ok(Opcode::Commit));
    assert!(!Opcode::Commit.from_backend());
    let record=Record::new(Opcode::Commit,1,7,Vec::new()).unwrap();
    assert_eq!(Header::decode(&record.encode().unwrap()[..HEADER_LEN]),Ok(record.header));
    for len in [1,4,16]{assert_eq!(Record::new(Opcode::Commit,1,7,alloc::vec![0;len]),Err(Error::Length));}
}
