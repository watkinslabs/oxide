use super::*;
#[test]
fn only_true_completes_and_nothing_decodes_as_pending(){
    for n in [0,2,0x103,u64::MAX,0xc000000d]{assert_eq!(outcome(n),Outcome::Failed);}
    assert_eq!(outcome(1),Outcome::Complete(true));
}
