"""Return bounded raw runtime ownership proof from a designated endpoint guest."""

import argparse
import json
import sys

from .collect import Recorder, guard
from .protocol import canonical


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--experiment',required=True)
    args=parser.parse_args()
    guard(args.experiment,privileged=True)
    recorder=Recorder(args.experiment)
    root=recorder.runtime()
    payload=dict(schema=2,kind='endpoint_runtime',experiment=args.experiment,root=root,
        artifacts=recorder.artifacts,objects={key:json.loads(data) for key,data in recorder.objects.items()})
    data=canonical(payload)
    if len(data)>256*1024:
        raise ValueError('endpoint runtime transport budget exceeded')
    sys.stdout.buffer.write(data)


if __name__=='__main__':
    main()
