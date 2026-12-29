"""Planning inputs in USD. Replace historical Stockholm unit prices before deploying."""
from argparse import ArgumentParser
from decimal import Decimal as D, ROUND_HALF_UP

def estimate(days=30, hours=16, large=".0864", medium=".0432", disk=".0836",
             ipv4=".005", tax="7.5", extras="0"):
    if not 0 <= hours <= 24 or days<=0 or any(D(v)<0 for v in (large,medium,disk,ipv4,tax,extras)):
        raise ValueError("check planning assumptions")
    compute = days*D(str(hours))*(2*D(large)+D(medium))
    storage = 250*D(disk)*days/30
    addresses = 3*24*days*D(ipv4)
    base = compute+storage+addresses+D(extras)
    total = base*(1+D(tax)/100)
    return {'Compute':compute,'gp3':storage,'Public IPv4':addresses,
            'Extras':D(extras),'Pre-tax':base,'Estimated tax':total-base,
            'Total':total,'Headroom':D('150')-total}

if __name__=='__main__':
    p=ArgumentParser(description=__doc__)
    p.add_argument('--days',type=int,default=30)
    p.add_argument('--hours',type=int,default=16)
    for key,v in dict(large='.0864',medium='.0432',disk='.0836',ipv4='.005',tax='7.5',extras='0').items():
        p.add_argument('--'+key,default=v)
    result=estimate(**vars(p.parse_args()))
    for k,v in result.items():
        print(f"{k:16} USD {v.quantize(D('0.01'), rounding=ROUND_HALF_UP):8}")
    if result['Headroom']<0:
        raise SystemExit('Over the USD 150 planning ceiling')
